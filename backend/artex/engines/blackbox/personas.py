"""Authorized personas for black-box discovery.

A persona is an authorized test identity. Its bearer token is resolved from a
SECURE REFERENCE (an environment-variable name), never passed or stored in
clear; the token is only ever sent to in-scope hosts through LiveHttpBackend and
is stripped from evidence by redaction. An anonymous persona (no credential) is
always included so pre-/post-authentication surface can be compared.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class DiscoveryPersona:
    name: str                          # anonymous | user_a | user_b | admin | ...
    credential_env: str | None = None  # NAME of env var holding the bearer token
    role: str = "user"

    @property
    def token(self) -> str | None:
        return os.environ.get(self.credential_env) if self.credential_env else None

    @property
    def authenticated(self) -> bool:
        return self.token is not None


def anonymous() -> DiscoveryPersona:
    return DiscoveryPersona(name="anonymous", role="anonymous")


def build_personas(specs: list[dict] | None) -> list[DiscoveryPersona]:
    """Build personas from [{name, credential_env, role?}]; always prepend anonymous.

    Credentials are referenced by env-var name only. A spec whose env var is not
    set yields an unauthenticated persona (it simply observes the public surface),
    never a fabricated session.
    """
    personas = [anonymous()]
    seen = {"anonymous"}
    for s in specs or []:
        name = s.get("name")
        if not name or name in seen:
            continue
        seen.add(name)
        personas.append(DiscoveryPersona(
            name=name, credential_env=s.get("credential_env"), role=s.get("role", "user")))
    return personas
