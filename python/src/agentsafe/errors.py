"""Exception types. Every error raised on purpose derives from AgentSafeError."""

from __future__ import annotations


class AgentSafeError(Exception):
    """Base class for all agentsafe errors."""


class BlockedURLError(AgentSafeError, ValueError):
    """The URL itself is not allowed: scheme, userinfo, malformed authority, bad port."""


class BlockedAddressError(AgentSafeError):
    """The destination host or one of its resolved addresses is not allowed."""

    def __init__(self, host: str, address: str | None, reason: str) -> None:
        self.host = host
        self.address = address
        self.reason = reason
        where = f"{host} ({address})" if address and address != host else host
        super().__init__(f"blocked destination {where}: {reason}")


class FetchError(AgentSafeError):
    """The request failed for a reason that is not a policy decision."""


class TooManyRedirectsError(FetchError):
    """More redirects than max_redirects."""


class ResponseTooLargeError(FetchError):
    """The response body went over max_bytes."""


class FetchTimeoutError(FetchError, TimeoutError):
    """The total deadline for the request, including redirects, ran out."""


class UnsafePathError(AgentSafeError, ValueError):
    """A path part was rejected or the result would leave the base directory."""


class InvalidSessionIdError(AgentSafeError, ValueError):
    """A session id failed validation."""
