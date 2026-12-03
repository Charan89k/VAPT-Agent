"""Human-gated validation state machine (Detected -> Validated/Reproduced)."""
from .state_machine import (  # noqa: F401
    LEGAL_TRANSITIONS, promote, TransitionError,
)
