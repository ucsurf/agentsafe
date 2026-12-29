import { lookup } from "node:dns/promises";
import { domainToASCII } from "node:url";
import { BlockedAddressError, BlockedURLError, FetchError, FetchTimeoutError } from "./errors.js";
import {
  blockedReason,
  canonicalIp,
  formatIPv4,
  networkContains,
  parseIPv4Legacy,
  parseNetwork,
  type Network,
} from "./ip.js";

/** Resolve a hostname to a list of IP address strings. */
export type Resolver = (host: string, port: number) => Promise<readonly string[]> | readonly string[];

/** A checked destination. Connect to `ip`, send `host` in the Host header and SNI. */
export interface Target {
  url: string;
  scheme: string;
  host: string;
  port: number;
  ip: string;
  path: string;
}

export interface CheckUrlOptions {
  /** Hostnames, IPs or CIDRs that skip the address checks. For development and tests only. */
  allowHosts?: Iterable<string> | AllowList;
  allowedSchemes?: Iterable<string>;
  resolver?: Resolver;
  /** Time limit for DNS resolution, in milliseconds. */
  timeoutMs?: number;
}

const BLOCKED_NAMES = new Set(["localhost", "metadata", "metadata.goog", "instance-data"]);
const BLOCKED_SUFFIXES = [".localhost", ".internal", ".local", ".home.arpa"];
const BAD_URL_CHARS = /[\\\x00-\x20\x7f]/;
const AUTHORITY = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]+)/;

export class AllowList {
  readonly names: ReadonlySet<string>;
  readonly networks: readonly Network[];
  constructor(entries: Iterable<string> = []) {
    const names = new Set<string>();
    const nets: Network[] = [];
    for (const raw of typeof entries === "string" ? [entries] : entries) {
      const net = parseNetwork(raw);
      if (net) nets.push(net);
      else names.add(raw.trim().toLowerCase().replace(/\.$/, ""));
    }
    this.names = names;
    this.networks = nets;
  }
  hasName(name: string): boolean {
    return this.names.has(name);
  }
  hasIp(ip: string): boolean {
    return this.networks.some((n) => networkContains(n, ip));
  }
}

function nameBlocked(name: string): boolean {
  return BLOCKED_NAMES.has(name) || BLOCKED_SUFFIXES.some((s) => name.endsWith(s));
}

export async function defaultResolver(host: string): Promise<string[]> {
  const found = await lookup(host, { all: true, verbatim: true });
  const out: string[] = [];
  for (const f of found) if (!out.includes(f.address)) out.push(f.address);
  return out;
}

async function withTimeout<T>(p: Promise<T>, ms: number | undefined, what: string): Promise<T> {
  if (ms === undefined) return p;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const t = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new FetchTimeoutError(`${what} timed out`)), Math.max(0, ms));
  });
  try {
    return await Promise.race([p, t]);
  } finally {
    clearTimeout(timer);
  }
}

function literalHost(hostname: string): string | null {
  if (hostname.startsWith("[")) return canonicalIp(hostname.slice(1, -1));
  let n: number | null;
  try {
    n = parseIPv4Legacy(hostname);
  } catch (e) {
    throw new BlockedURLError((e as Error).message);
  }
  return n === null ? null : formatIPv4(n);
}

/**
 * Validate a URL and pick the one address to connect to.
 * Throws BlockedURLError for a bad URL and BlockedAddressError for a bad destination.
 * Every resolved address must be allowed, not just the first.
 */
export async function checkUrl(url: string, options: CheckUrlOptions = {}): Promise<Target> {
  if (typeof url !== "string") throw new TypeError("url must be a string");
  if (BAD_URL_CHARS.test(url)) {
    throw new BlockedURLError("URL contains a backslash, whitespace or control character");
  }
  const schemes = new Set([...(options.allowedSchemes ?? ["http", "https"])].map((s) => s.toLowerCase()));
  const lead = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(url);
  if (lead && !schemes.has((lead[1] as string).toLowerCase())) {
    throw new BlockedURLError(`scheme "${(lead[1] as string).toLowerCase()}" is not allowed`);
  }
  const auth = AUTHORITY.exec(url);
  if (!auth) throw new BlockedURLError("URL must have the form scheme://host/...");
  if ((auth[1] as string).includes("@")) throw new BlockedURLError("credentials in the URL are not allowed");
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new BlockedURLError("malformed URL");
  }
  const scheme = u.protocol.slice(0, -1).toLowerCase();
  if (!schemes.has(scheme)) throw new BlockedURLError(`scheme "${scheme}" is not allowed`);
  if (u.username || u.password) throw new BlockedURLError("credentials in the URL are not allowed");
  if (!u.hostname) throw new BlockedURLError("URL has no host");
  const port = u.port ? Number(u.port) : scheme === "https" ? 443 : 80;
  if (port === 0) throw new BlockedURLError("port 0 is not allowed");
  const path = (u.pathname || "/") + u.search;
  const allow = options.allowHosts instanceof AllowList ? options.allowHosts : new AllowList(options.allowHosts ?? []);

  const literal = literalHost(u.hostname);
  if (literal !== null) {
    if (!allow.hasIp(literal)) {
      const reason = blockedReason(literal);
      if (reason) throw new BlockedAddressError(literal, literal, reason);
    }
    return { url, scheme, host: literal, port, ip: literal, path };
  }

  const name = domainToASCII(u.hostname).replace(/\.$/, "");
  if (!name) throw new BlockedURLError("URL has no host");
  const nameAllowed = allow.hasName(name);
  if (!nameAllowed && nameBlocked(name)) throw new BlockedAddressError(name, null, "blocked hostname");
  const resolver = options.resolver ?? defaultResolver;
  let found: readonly string[];
  try {
    found = await withTimeout(Promise.resolve(resolver(name, port)), options.timeoutMs, `DNS resolution for ${name}`);
  } catch (e) {
    if (e instanceof FetchError) throw e;
    throw new FetchError(`could not resolve ${name}: ${(e as Error).message}`, { cause: e });
  }
  if (found.length === 0) throw new FetchError(`could not resolve ${name}`);
  const addrs: string[] = [];
  for (const raw of found) {
    try {
      addrs.push(canonicalIp(String(raw).split("%")[0] as string));
    } catch {
      throw new BlockedAddressError(name, String(raw), "resolver returned an invalid address");
    }
  }
  if (!nameAllowed) {
    for (const a of addrs) {
      if (allow.hasIp(a)) continue;
      const reason = blockedReason(a);
      if (reason) throw new BlockedAddressError(name, a, reason);
    }
  }
  return { url, scheme, host: name, port, ip: addrs[0] as string, path };
}
