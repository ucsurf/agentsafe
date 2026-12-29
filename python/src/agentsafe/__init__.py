"""Safe-by-default helpers for AI agent tools and MCP servers."""

from .errors import (
    AgentSafeError,
    BlockedAddressError,
    BlockedURLError,
    FetchError,
    FetchTimeoutError,
    InvalidSessionIdError,
    ResponseTooLargeError,
    TooManyRedirectsError,
    UnsafePathError,
)
from .fetch import FetchResponse, safe_fetch
from .netguard import Target, blocked_reason, check_url, is_blocked_ip
from .origin import (
    OriginHostMiddleware,
    OriginHostPolicy,
    OriginHostResult,
    check_origin_host,
    localhost_policy,
)
from .paths import safe_join, safe_open
from .session import (
    constant_time_equals,
    ensure_session_id,
    new_session_id,
    validate_session_id,
)

__version__ = "0.1.0"

__all__ = [
    "AgentSafeError",
    "BlockedAddressError",
    "BlockedURLError",
    "FetchError",
    "FetchResponse",
    "FetchTimeoutError",
    "InvalidSessionIdError",
    "OriginHostMiddleware",
    "OriginHostPolicy",
    "OriginHostResult",
    "ResponseTooLargeError",
    "Target",
    "TooManyRedirectsError",
    "UnsafePathError",
    "__version__",
    "blocked_reason",
    "check_origin_host",
    "check_url",
    "constant_time_equals",
    "ensure_session_id",
    "is_blocked_ip",
    "localhost_policy",
    "new_session_id",
    "safe_fetch",
    "safe_join",
    "safe_open",
    "validate_session_id",
]
