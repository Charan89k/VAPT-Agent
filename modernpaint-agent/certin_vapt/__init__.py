"""CERT-In OFFPST AI VAPT Agent.

A Claude-orchestrated vulnerability-assessment agent that discovers an
application's attack surface across many parameters, validates findings,
scores them with CVSS v4.0, captures reproducible evidence, and emits a
report in the CERT-In OFFPST format.

See PLAN_OF_ACTION.md for the design and the mapping to the Truth Labs
7-stage VAPT lifecycle.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
