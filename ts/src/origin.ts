import type { IncomingMessage, ServerResponse } from "node:http";

/**
 * Origin and Host checks for MCP Streamable HTTP servers. The MCP transport
 * spec asks servers to validate Origin and answer 403 when it is not
 * acceptable, so a web page cannot use DNS rebinding to reach a server on
 * localhost. Checking Host against an allowlist covers clients without Origin.
 */

export interface OriginHostResult {
  ok: boolean;
  status: number;
  reason: string;
}

export interface OriginHostOptions {
  /** Entries like "localhost:8000", "localhost:*" or "localhost" (any port). Required. */
  allowedHosts: Iterable<string>;
  /** Exact origins. When omitted, an Origin is accepted if its host and port are in allowedHosts. */
  allowedOrigins?: Iterable<string>;
  /** Accept requests without an Origin header. Default true. */
  allowMissingOrigin?: boolean;
}

export type HeaderSource =
  | Record<string, string | string[] | undefined>
  | Iterable<readonly [string, string]>
  | { forEach(cb: (value: string, key: string) => void): void };

const HOSTNAME = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$/;
const V6 = /^\[[0-9a-f:.]+\]$/;
const DEFAULT_PORTS: Record<string, number> = { http: 80, https: 443 };

type HostPort = { host: string; port: number | null; anyPort: boolean };
type Origin = { scheme: string; host: string; port: number };

function parseHostPort(value: string): HostPort | null {
  if (!/^[\x00-\x7f]*$/.test(value)) return null;
  const text = value.trim().toLowerCase();
  if (!text) return null;
  let host: string;
  let rest: string | null;
  if (text.startsWith("[")) {
    const end = text.indexOf("]");
    if (end < 0) return null;
    host = text.slice(0, end + 1);
    const after = text.slice(end + 1);
    if (after) {
      if (!after.startsWith(":")) return null;
      rest = after.slice(1);
    } else rest = null;
    if (!V6.test(host)) return null;
  } else {
    const i = text.indexOf(":");
    host = i < 0 ? text : text.slice(0, i);
    rest = i < 0 ? null : text.slice(i + 1);
    if (!HOSTNAME.test(host)) return null;
    host = host.replace(/\.$/, "");
  }
  let port: number | null = null;
  let anyPort = false;
  if (rest !== null) {
    if (rest === "*") anyPort = true;
    else if (/^[0-9]+$/.test(rest) && Number(rest) > 0 && Number(rest) < 65536) port = Number(rest);
    else return null;
  }
  return { host, port, anyPort };
}

function parseOrigin(value: string): Origin | null {
  if (!/^[\x00-\x7f]*$/.test(value)) return null;
  const text = value.trim().toLowerCase();
  const m = /^(https?):\/\/([^/?#@]+)$/.exec(text);
  if (!m) return null;
  const scheme = m[1] as string;
  const hp = parseHostPort(m[2] as string);
  if (!hp || hp.anyPort) return null;
  return { scheme, host: hp.host, port: hp.port ?? (DEFAULT_PORTS[scheme] as number) };
}

function collect(headers: HeaderSource): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const add = (k: string, v: string) => {
    const key = k.toLowerCase();
    const list = out.get(key) ?? [];
    list.push(v);
    out.set(key, list);
  };
  if (typeof (headers as { forEach?: unknown }).forEach === "function" && !Array.isArray(headers)) {
    (headers as { forEach(cb: (v: string, k: string) => void): void }).forEach((v, k) => add(k, v));
  } else if (Symbol.iterator in Object(headers)) {
    for (const [k, v] of headers as Iterable<readonly [string, string]>) add(k, v);
  } else {
    for (const [k, v] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
      if (v === undefined) continue;
      for (const item of Array.isArray(v) ? v : [v]) add(k, item);
    }
  }
  return out;
}

/** A parsed allowlist. Build it once and call check() per request. */
export class OriginHostPolicy {
  private readonly hosts: HostPort[];
  private readonly origins: Origin[] | null;
  readonly allowMissingOrigin: boolean;

  constructor(options: OriginHostOptions) {
    const hostList = typeof options.allowedHosts === "string" ? [options.allowedHosts] : [...options.allowedHosts];
    this.hosts = hostList.map((h) => {
      const p = parseHostPort(h);
      if (!p) throw new TypeError(`invalid allowed host: ${h}`);
      return p;
    });
    if (this.hosts.length === 0) throw new TypeError("allowedHosts must not be empty");
    if (options.allowedOrigins === undefined) this.origins = null;
    else {
      const list = typeof options.allowedOrigins === "string" ? [options.allowedOrigins] : [...options.allowedOrigins];
      this.origins = list.map((o) => {
        const p = parseOrigin(o);
        if (!p) throw new TypeError(`invalid allowed origin: ${o} (wildcards are not supported)`);
        return p;
      });
    }
    this.allowMissingOrigin = options.allowMissingOrigin ?? true;
  }

  private hostOk(host: string, port: number | null): boolean {
    return this.hosts.some((h) => h.host === host && (h.port === null || h.anyPort || h.port === port));
  }

  check(headers: HeaderSource): OriginHostResult {
    const values = collect(headers);
    const hosts = values.get("host") ?? [];
    if (hosts.length !== 1) return { ok: false, status: 400, reason: "missing or duplicate Host header" };
    const hp = parseHostPort(hosts[0] as string);
    if (!hp || hp.anyPort) return { ok: false, status: 400, reason: "malformed Host header" };
    if (!this.hostOk(hp.host, hp.port)) return { ok: false, status: 403, reason: "Host not allowed" };
    const origins = values.get("origin") ?? [];
    if (origins.length === 0) {
      return this.allowMissingOrigin
        ? { ok: true, status: 200, reason: "ok" }
        : { ok: false, status: 403, reason: "Origin header required" };
    }
    if (origins.length !== 1) return { ok: false, status: 403, reason: "duplicate Origin header" };
    const o = parseOrigin(origins[0] as string);
    if (!o) return { ok: false, status: 403, reason: "Origin not allowed" };
    const ok =
      this.origins === null
        ? this.hostOk(o.host, o.port)
        : this.origins.some((a) => a.scheme === o.scheme && a.host === o.host && a.port === o.port);
    return ok ? { ok: true, status: 200, reason: "ok" } : { ok: false, status: 403, reason: "Origin not allowed" };
  }
}

/** Check one request's Host and Origin headers. 400 for a missing or malformed Host, 403 for anything not allowed. */
export function checkOriginHost(headers: HeaderSource, options: OriginHostOptions): OriginHostResult {
  return new OriginHostPolicy(options).check(headers);
}

/** Policy for a server bound to loopback on one port. */
export function localhostPolicy(port: number, options: { allowMissingOrigin?: boolean } = {}): OriginHostPolicy {
  return new OriginHostPolicy({
    allowedHosts: [`localhost:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`],
    ...(options.allowMissingOrigin !== undefined ? { allowMissingOrigin: options.allowMissingOrigin } : {}),
  });
}

function rawPairs(req: IncomingMessage): Array<[string, string]> {
  const raw = req.rawHeaders;
  const out: Array<[string, string]> = [];
  for (let i = 0; i + 1 < raw.length; i += 2) out.push([raw[i] as string, raw[i + 1] as string]);
  return out;
}

/**
 * Middleware for Express, Connect or plain node:http.
 *
 *   app.use(originHostMiddleware(localhostPolicy(3000)));
 *   // node:http: if (!guard(req, res)) return;
 *
 * Returns true when the request may continue. Uses rawHeaders so duplicate
 * Host headers are seen.
 */
export function originHostMiddleware(policy: OriginHostPolicy | OriginHostOptions) {
  const p = policy instanceof OriginHostPolicy ? policy : new OriginHostPolicy(policy);
  return function originHostGuard(req: IncomingMessage, res: ServerResponse, next?: (err?: unknown) => void): boolean {
    const result = p.check(rawPairs(req));
    if (result.ok) {
      next?.();
      return true;
    }
    res.statusCode = result.status;
    res.setHeader("content-type", "text/plain; charset=utf-8");
    res.end(result.reason + "\n");
    return false;
  };
}
