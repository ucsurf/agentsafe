import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { InvalidSessionIdError } from "./errors.js";

const SESSION_RE = /^[A-Za-z0-9_-]+$/;
export const MIN_LENGTH = 22; // 22 base64url characters carry 132 bits
export const MAX_LENGTH = 256;

/** A URL-safe random id from the OS CSPRNG. 32 bytes = 256 bits. */
export function newSessionId(nbytes = 32): string {
  if (!Number.isInteger(nbytes) || nbytes < 16) throw new RangeError("nbytes must be at least 16 (128 bits)");
  return randomBytes(nbytes).toString("base64url");
}

export interface SessionIdOptions {
  minLength?: number;
  maxLength?: number;
}

/** True if value is a string of base64url characters with a sane length. Shape only. */
export function validateSessionId(value: unknown, options: SessionIdOptions = {}): value is string {
  if (typeof value !== "string") return false;
  const min = options.minLength ?? MIN_LENGTH;
  const max = options.maxLength ?? MAX_LENGTH;
  return value.length >= min && value.length <= max && SESSION_RE.test(value);
}

/** Return value if it is a valid session id, else throw InvalidSessionIdError. */
export function ensureSessionId(value: unknown, options: SessionIdOptions = {}): string {
  if (!validateSessionId(value, options)) throw new InvalidSessionIdError("invalid session id");
  return value;
}

function digest(v: string | Uint8Array): Buffer {
  return createHash("sha256").update(typeof v === "string" ? Buffer.from(v, "utf8") : v).digest();
}

/** Compare two tokens without leaking where or whether their lengths differ. null/undefined never match. */
export function constantTimeEquals(a: string | Uint8Array | null | undefined, b: string | Uint8Array | null | undefined): boolean {
  if (a == null || b == null) return false;
  const okType = (v: unknown) => typeof v === "string" || v instanceof Uint8Array;
  if (!okType(a) || !okType(b)) return false;
  return timingSafeEqual(digest(a), digest(b));
}
