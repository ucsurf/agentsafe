/** Base class for all agentsafe errors. */
export class AgentSafeError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
  }
}

/** The URL itself is not allowed: scheme, userinfo, malformed authority, bad port. */
export class BlockedURLError extends AgentSafeError {}

/** The destination host or one of its resolved addresses is not allowed. */
export class BlockedAddressError extends AgentSafeError {
  readonly host: string;
  readonly address: string | null;
  readonly reason: string;
  constructor(host: string, address: string | null, reason: string) {
    const where = address && address !== host ? `${host} (${address})` : host;
    super(`blocked destination ${where}: ${reason}`);
    this.host = host;
    this.address = address;
    this.reason = reason;
  }
}

/** The request failed for a reason that is not a policy decision. */
export class FetchError extends AgentSafeError {}
/** More redirects than maxRedirects. */
export class TooManyRedirectsError extends FetchError {}
/** The response body went over maxBytes. */
export class ResponseTooLargeError extends FetchError {}
/** The total deadline for the request, including redirects, ran out. */
export class FetchTimeoutError extends FetchError {}
/** A path part was rejected or the result would leave the base directory. */
export class UnsafePathError extends AgentSafeError {}
/** A session id failed validation. */
export class InvalidSessionIdError extends AgentSafeError {}
