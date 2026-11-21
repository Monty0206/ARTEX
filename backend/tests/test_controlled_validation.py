"""Phase 5 — controlled-validation gate + service tests.

Positive and negative for every authorization condition, plus the attack
scenarios: engine/AI self-granting, confirmation reuse across assessments,
writing to production, and writing outside approved resources.
"""
from __future__ import annotations

import datetime as dt

import pytest

from artex.authorization import (
    Action,
    AuthorizationRecord,
    ConfirmationRef,
    ScopeEntry,
    TestEnvironmentRef,
    TestResourceRef,
    authorize,
)

NOW = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
OP = "operator@artex"
SCOPE = [ScopeEntry("domain", "example.com")]


def mk_auth(**over):
    base = dict(
        approved_by=OP, approved_at=NOW, intensity="validated", status="authorized",
        operator_id=OP, assessment_id="A1", allow_controlled_writes=True,
        granted_by=OP, write_quota=10, writes_used=0, test_accounts=("ACCT_A",),
        cw_confirmation=ConfirmationRef(OP, NOW, "A1", True),
    )
    base.update(over)
    return AuthorizationRecord(**base)


def mk_env(**over):
    base = dict(id="E1", classification="non_production", isolated=True, approved=True,
                approved_by=OP, scope_targets=("example.com",), status="active")
    base.update(over)
    return TestEnvironmentRef(**base)


def mk_res(**over):
    base = dict(id="R1", environment_id="E1",
                identifier="https://example.com/orders/test1", scope_target="example.com",
                origin="artex_created", disposable=True, status="active")
    base.update(over)
    return TestResourceRef(**base)


def mk_write(**over):
    base = dict(description="update disposable test record",
                target="https://example.com/orders/test1", intensity="validated",
                mutating=True, test_resource_id="R1", operation="update",
                write_batch_size=1, credential_ref="ACCT_A", reversible=True)
    base.update(over)
    return Action(**base)


def allow_of(action=None, auth=None, envs=None, res=None):
    return authorize(action or mk_write(), auth or mk_auth(), SCOPE,
                     res if res is not None else [mk_res()],
                     envs if envs is not None else [mk_env()], now=NOW)


# ---- positive -------------------------------------------------------------

def test_fully_authorized_controlled_write_allowed():
    d = allow_of()
    assert d.allowed and d.reason == "authorized controlled write"
    assert d.matched_environment.id == "E1" and d.matched_test_resource.id == "R1"
    assert d.checks["credential_isolated"] and d.checks["operator_confirmation_fresh"]


def test_read_validation_unaffected_by_environment_gate():
    # Non-mutating validated read in scope is allowed with NO environment/resource.
    read = Action("read orders", "https://example.com/orders/1", intensity="validated")
    d = authorize(read, mk_auth(), SCOPE, [], [], now=NOW)
    assert d.allowed and d.checks.get("non_mutating")


# ---- negative: one condition flipped, each denies with "mutating" ----------

@pytest.mark.parametrize("auth_over", [
    {"allow_controlled_writes": False},        # no grant
    {"granted_by": "engine"},                  # grant not by operator
    {"operator_id": ""},                       # no operator identity
    {"cw_confirmation": None},                 # missing confirmation
    {"cw_confirmation": ConfirmationRef(OP, NOW, "A1", active=False)},  # inactive
    {"cw_confirmation": ConfirmationRef("someone", NOW, "A1", True)},   # wrong operator
    {"cw_confirmation": ConfirmationRef(OP, NOW, "OTHER", True)},       # other assessment
    {"writes_used": 10, "write_quota": 10},    # quota exhausted
])
def test_auth_conditions_denied(auth_over):
    d = allow_of(auth=mk_auth(**auth_over))
    assert not d.allowed and "mutating" in d.reason


@pytest.mark.parametrize("env_over,expect", [
    ({"classification": "production"}, "production"),
    ({"classification": "unclassified"}, "classified"),
    ({"isolated": False}, "isolated"),
    ({"approved": False}, "approved"),
    ({"approved_by": "intruder"}, "approved"),
])
def test_environment_conditions_denied(env_over, expect):
    d = allow_of(envs=[mk_env(**env_over)])
    assert not d.allowed and "mutating" in d.reason and expect in d.reason


def test_no_environment_configured_denies():
    d = allow_of(envs=[])
    assert not d.allowed and "no approved test environment" in d.reason


def test_ambiguous_environment_denies():
    e1 = mk_env(id="E1")
    e2 = mk_env(id="E2")  # both claim example.com
    d = allow_of(envs=[e1, e2])
    assert not d.allowed and "no approved test environment" in d.reason


@pytest.mark.parametrize("res_over", [
    {"origin": "operator_declared"},           # not ARTEX-created
    {"disposable": False},                     # not disposable
    {"status": "cleaned_up"},                  # not active
    {"environment_id": "E2"},                  # different environment
    {"scope_target": "other.com"},             # out of target scope
])
def test_resource_conditions_denied(res_over):
    d = allow_of(res=[mk_res(**res_over)])
    assert not d.allowed and "mutating" in d.reason


def test_missing_resource_denies():
    d = allow_of(res=[])
    assert not d.allowed and "mutating" in d.reason


@pytest.mark.parametrize("act_over,frag", [
    ({"intensity": "safe"}, "validated"),
    ({"operation": "delete"}, "destructive"),
    ({"write_batch_size": 2}, "bulk"),
    ({"reversible": False}, "reversible"),
    ({"credential_ref": "ACCT_X"}, "credential"),
])
def test_action_conditions_denied(act_over, frag):
    d = allow_of(action=mk_write(**act_over))
    assert not d.allowed and "mutating" in d.reason and frag in d.reason


# ---- headline attack scenarios --------------------------------------------

def test_engine_cannot_self_grant():
    """An engine/AI only authors an Action; it has no field to grant a write.
    With the operator grant absent, a fully-formed write Action is denied."""
    ungranted = mk_auth(allow_controlled_writes=False)
    d = allow_of(auth=ungranted)
    assert not d.allowed and "controlled-write authorization" in d.reason
    # Even if the grant flag were set by a non-operator, it is rejected:
    d2 = allow_of(auth=mk_auth(granted_by="asri-engine"))
    assert not d2.allowed and "not by the authorized operator" in d2.reason


def test_confirmation_cannot_be_reused_across_assessments():
    # A confirmation issued for assessment A1 does not authorize writes in A2.
    auth_a2 = mk_auth(assessment_id="A2",
                      cw_confirmation=ConfirmationRef(OP, NOW, "A1", True))
    d = authorize(mk_write(), auth_a2, SCOPE, [mk_res()], [mk_env()], now=NOW)
    assert not d.allowed and "fresh operator confirmation" in d.reason


def test_write_to_production_denied_even_if_resource_disposable():
    d = allow_of(envs=[mk_env(classification="production")], res=[mk_res(disposable=True)])
    assert not d.allowed and "production environment is read-only" in d.reason


def test_write_outside_approved_resource_denied():
    # target maps to the approved env but the resource id doesn't exist
    d = allow_of(action=mk_write(test_resource_id="UNKNOWN"))
    assert not d.allowed and "mutating" in d.reason


# ---- compatibility: default record still denies mutations with "mutating" --

def test_default_authorization_record_denies_mutation():
    d = authorize(mk_write(), AuthorizationRecord(OP, NOW, "validated"), SCOPE, now=NOW)
    assert not d.allowed and "mutating" in d.reason


# ---- service: gate revalidation + ledger + redacted evidence --------------

class _FakeExecutor:
    def __init__(self):
        self.calls = 0

    def perform(self, action, test_resource):
        self.calls += 1
        return {
            "request": {"method": "PATCH", "url": test_resource.identifier,
                        "headers": {"Authorization": "Bearer SECRETTOKEN"},
                        "body": {"owner_id": "test-acct", "password": "hunter2"}},
            "response": {"status": 200, "headers": {"Set-Cookie": "sid=leak"},
                         "body": {"ok": True}},
            "before": {"owner_id": "orig"}, "after": {"owner_id": "test-acct"},
        }


def _seed_assessment(session, *, assessment_id_suffix="svc", confirm_assessment=None,
                     env_classification="non_production", grant=True):
    from artex.models import (Assessment, AssessmentStatus, Authorization, Target,
                              TargetKind, TestEnvironment, TestResource)
    a = Assessment(name=f"cv-{assessment_id_suffix}", status=AssessmentStatus.authorized)
    a.targets.append(Target(kind=TargetKind.domain, value="example.com"))
    session.add(a)
    session.flush()
    conf_aid = confirm_assessment or a.id
    a.authorization = Authorization(
        approved_by=OP, intensity="validated", scope_hash="x",
        operator_id=OP, allow_controlled_writes=1 if grant else 0, granted_by=OP,
        granted_at=NOW, write_quota=5, writes_used=0, test_accounts=["ACCT_A"],
        cw_confirmation={"confirmed_by": OP, "confirmed_at": NOW.isoformat(),
                         "assessment_id": conf_aid, "active": True, "nonce": "n1"},
    )
    env = TestEnvironment(assessment_id=a.id, name="staging", classification=env_classification,
                          isolated=1, approved=1, approved_by=OP, approved_at=NOW,
                          scope_targets=["example.com"], status="active")
    session.add(env)
    session.flush()
    res = TestResource(assessment_id=a.id, environment_id=env.id, kind="record",
                       identifier="https://example.com/orders/test1", scope_target="example.com",
                       origin="artex_created", disposable=1, status="active")
    session.add(res)
    session.commit()
    return a, env, res


def test_service_allows_and_records_redacted_evidence(db_session):
    from artex.engines.validation.service import ControlledWriteService
    from artex.models import Authorization, WriteLedger

    a, env, res = _seed_assessment(db_session, assessment_id_suffix="ok")
    ex = _FakeExecutor()
    svc = ControlledWriteService(db_session, executor=ex)
    action = Action("update test order", "https://example.com/orders/test1",
                    intensity="validated", mutating=True, test_resource_id=res.id,
                    operation="update", credential_ref="ACCT_A", reversible=True)
    result = svc.attempt_write(assessment_id=a.id, action=action, engine="engineD")

    assert result.decision.allowed and ex.calls == 1
    # ledger attribution (req. 8)
    led = db_session.get(WriteLedger, result.ledger_id)
    assert led.decision == "allow" and led.operator_id == OP
    assert led.environment_id == env.id and led.test_resource_id == res.id
    assert led.environment_classification == "non_production" and led.confirmed_by == OP
    # quota consumed
    assert db_session.get(Authorization, a.authorization.id).writes_used == 1
    # redacted, provenance-stamped evidence; secrets absent
    from artex.models import Evidence
    ev = db_session.get(Evidence, result.evidence_id)
    assert ev.redacted and len(ev.original_sha256) == 64 and ev.provenance["operator_id"] == OP
    blob = str(ev.data)
    for secret in ("SECRETTOKEN", "hunter2", "sid=leak"):
        assert secret not in blob


def test_service_denies_production_and_performs_no_write(db_session):
    from artex.engines.validation.service import ControlledWriteService
    from artex.models import Authorization, WriteLedger

    a, env, res = _seed_assessment(db_session, assessment_id_suffix="prod",
                                   env_classification="production")
    ex = _FakeExecutor()
    svc = ControlledWriteService(db_session, executor=ex)
    action = Action("update prod", "https://example.com/orders/test1",
                    intensity="validated", mutating=True, test_resource_id=res.id,
                    operation="update", credential_ref="ACCT_A", reversible=True)
    result = svc.attempt_write(assessment_id=a.id, action=action)

    assert not result.decision.allowed and ex.calls == 0   # no write performed
    assert result.finding_id is None
    led = db_session.get(WriteLedger, result.ledger_id)
    assert led.decision == "deny" and "production" in led.reason
    assert db_session.get(Authorization, a.authorization.id).writes_used == 0


def test_service_denies_reused_confirmation_across_assessments(db_session):
    from artex.engines.validation.service import ControlledWriteService

    # Confirmation issued for a different assessment id => denied.
    a, env, res = _seed_assessment(db_session, assessment_id_suffix="reuse",
                                   confirm_assessment="SOME_OTHER_ASSESSMENT")
    svc = ControlledWriteService(db_session, executor=_FakeExecutor())
    action = Action("update", "https://example.com/orders/test1", intensity="validated",
                    mutating=True, test_resource_id=res.id, operation="update",
                    credential_ref="ACCT_A", reversible=True)
    result = svc.attempt_write(assessment_id=a.id, action=action)
    assert not result.decision.allowed and "fresh operator confirmation" in result.decision.reason


def test_service_denies_when_not_granted_engine_cannot_self_grant(db_session):
    from artex.engines.validation.service import ControlledWriteService

    a, env, res = _seed_assessment(db_session, assessment_id_suffix="nogrant", grant=False)
    svc = ControlledWriteService(db_session, executor=_FakeExecutor())
    action = Action("update", "https://example.com/orders/test1", intensity="validated",
                    mutating=True, test_resource_id=res.id, operation="update",
                    credential_ref="ACCT_A", reversible=True)
    result = svc.attempt_write(assessment_id=a.id, action=action)
    assert not result.decision.allowed and "controlled-write authorization" in result.decision.reason
