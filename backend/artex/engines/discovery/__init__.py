"""Phase 2 — Public Attack-Surface Discovery (Engine A).

Real, working discovery over an injectable probe backend. Every probe is gated
by the deterministic authorization core (no probe runs without an allow
decision), rate-limited, timeout-bounded, audited, and evidence-recorded.
"""
from .engine import DiscoveryParams, PublicSurfaceDiscoveryEngine  # noqa: F401
from .probes import (  # noqa: F401
    LiveProbeBackend,
    ProbeBackend,
    RateLimiter,
    RateLimitExceeded,
    SyntheticProbeBackend,
)
