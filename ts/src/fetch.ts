import * as http from "node:http";
import * as https from "node:https";
import { isIPv6, type LookupFunction } from "node:net";
import {
  BlockedURLError,
  FetchError,
  FetchTimeoutError,
  ResponseTooLargeError,
  TooManyRedirectsError,
} from "./errors.js";
import { AllowList, checkUrl, type Resolver, type Target } from "./netguard.js";

export const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
const SENSITIVE_HEADERS = new Set(["authorization", "cookie", "proxy-authorization"]);
const FORBIDDEN_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection"]);

export type HeaderInput = Record<string, string> | Iterable<readonly [string, string]>;

export interface SafeFetchOptions {
  method?: string;
  headers?: HeaderInput;
  body?: string | Uint8Array;
  /** Total time for the whole call, redirects included. Default 10000. */
  timeoutMs?: number;
  /** Response body limit in bytes. Default 10 MiB. */
  maxBytes?: number;
  /** Default 5. */
  maxRedirects?: number;
  /** Hostnames, IPs or CIDRs that skip the address checks. For development and tests only. */
  allowHosts?: Iterable<string>;
  allowedSchemes?: Iterable<string>;
  allowHttpsDowngrade?: boolean;
  resolver?: Resolver;
  /** Extra TLS options, for example a test CA. Verification cannot be turned off here. */
  ca?: string | Buffer | Array<string | Buffer>;
}

export interface SafeFetchResponse {
  status: number;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: Uint8Array;
  /** The IP address the final request connected to. */
  address: string;
  redirects: string[];
  header(name: string): string | undefined;
  text(): string;
  json(): unknown;
}

function cleanHeaders(input: HeaderInput | undefined): Array<[string, string]> {
  if (!input) return [];
  const entries: Iterable<readonly [string, string]> =
    Symbol.iterator in Object(input) ? (input as Iterable<readonly [string, string]>) : Object.entries(input);
  const out: Array<[string, string]> = [];
  for (const [rawName, rawValue] of entries) {
    const name = String(rawName);
    const value = String(rawValue);
    if (/[\r\n\0]/.test(name + value)) throw new TypeError(`header "${name}" contains CR, LF or NUL`);
    if (FORBIDDEN_HEADERS.has(name.toLowerCase())) {
      throw new TypeError(`header "${name}" is set by safeFetch and cannot be overridden`);
    }
    out.push([name, value]);
  }
  return out;
}

interface RawResult {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Uint8Array;
}

function oneRequest(
  target: Target,
  method: string,
  headers: Array<[string, string]>,
  body: Uint8Array | undefined,
  deadline: number,
  maxBytes: number,
  ca: SafeFetchOptions["ca"],
): Promise<RawResult> {
  return new Promise<RawResult>((resolve, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      reject(new FetchTimeoutError("request timed out"));
      return;
    }
    let settled = false;
    const done = (err: Error | null, value?: RawResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(value as RawResult);
    };
    const v6 = isIPv6(target.host);
    const defaultPort = target.scheme === "https" ? 443 : 80;
    const hostHeader = (v6 ? `[${target.host}]` : target.host) + (target.port === defaultPort ? "" : `:${target.port}`);
    const outHeaders: http.OutgoingHttpHeaders = { host: hostHeader };
    const lower = new Set(headers.map(([n]) => n.toLowerCase()));
    if (!lower.has("accept-encoding")) outHeaders["accept-encoding"] = "identity";
    if (!lower.has("user-agent")) outHeaders["user-agent"] = "agentsafe";
    for (const [n, v] of headers) outHeaders[n] = v;
    if (body !== undefined) outHeaders["content-length"] = String(body.byteLength);
    const pinned: LookupFunction = (_host, opts, cb) => {
      const family = isIPv6(target.ip) ? 6 : 4;
      if ((opts as { all?: boolean }).all) {
        (cb as unknown as (e: null, a: Array<{ address: string; family: number }>) => void)(null, [
          { address: target.ip, family },
        ]);
      } else {
        cb(null, target.ip, family);
      }
    };
    const common: http.RequestOptions = {
      host: target.host,
      port: target.port,
      method,
      path: target.path,
      headers: outHeaders,
      setHost: false,
      agent: false,
      lookup: pinned,
    };
    const req =
      target.scheme === "https"
        ? https.request({
            ...common,
            servername: v6 || /^[0-9.]+$/.test(target.host) ? undefined : target.host,
            rejectUnauthorized: true,
            ...(ca !== undefined ? { ca } : {}),
          })
        : http.request(common);
    const timer = setTimeout(() => {
      const err = new FetchTimeoutError("request timed out");
      done(err);
      req.destroy(err);
    }, remaining);
    req.on("error", (e) => done(e instanceof FetchError ? e : new FetchError(`request to ${target.host} failed: ${e.message}`, { cause: e })));
    req.on("response", (res) => {
      const status = res.statusCode ?? 0;
      if (REDIRECT_STATUSES.has(status) || method === "HEAD") {
        res.destroy();
        done(null, { status, headers: res.headers, body: new Uint8Array() });
        return;
      }
      const declared = res.headers["content-length"];
      if (declared !== undefined && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
        const err = new ResponseTooLargeError(`Content-Length ${declared} is over maxBytes=${maxBytes}`);
        done(err);
        req.destroy(err);
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (chunk: Buffer) => {
        total += chunk.length;
        if (total > maxBytes) {
          const err = new ResponseTooLargeError(`response body is over maxBytes=${maxBytes}`);
          done(err);
          req.destroy(err);
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => done(null, { status, headers: res.headers, body: new Uint8Array(Buffer.concat(chunks)) }));
      res.on("error", (e) => done(e instanceof FetchError ? e : new FetchError(e.message, { cause: e })));
    });
    req.end(body === undefined ? undefined : Buffer.from(body));
  });
}

function makeResponse(r: RawResult, url: string, address: string, redirects: string[]): SafeFetchResponse {
  return {
    status: r.status,
    url,
    headers: r.headers,
    body: r.body,
    address,
    redirects,
    header(name: string) {
      const v = r.headers[name.toLowerCase()];
      return Array.isArray(v) ? v.join(", ") : v;
    },
    text() {
      return new TextDecoder().decode(r.body);
    },
    json() {
      return JSON.parse(new TextDecoder().decode(r.body));
    },
  };
}

/**
 * Fetch a URL without letting it reach internal addresses.
 *
 * DNS is resolved once per hop and the socket goes to that address. Redirects
 * are followed by hand and every hop is checked again. timeoutMs covers the
 * whole call. allowHosts is an explicit opt-in for development and tests.
 */
export async function safeFetch(url: string, options: SafeFetchOptions = {}): Promise<SafeFetchResponse> {
  let method = (options.method ?? "GET").toUpperCase();
  if (!/^[A-Z]+$/.test(method)) throw new TypeError("invalid HTTP method");
  const timeoutMs = options.timeoutMs ?? 10_000;
  const maxBytes = options.maxBytes ?? 10 * 1024 * 1024;
  const maxRedirects = options.maxRedirects ?? 5;
  if (timeoutMs <= 0 || maxBytes < 0 || maxRedirects < 0) {
    throw new RangeError("maxRedirects and maxBytes must be >= 0 and timeoutMs > 0");
  }
  const deadline = Date.now() + timeoutMs;
  const allow = new AllowList(options.allowHosts ?? []);
  const schemes = [...(options.allowedSchemes ?? ["http", "https"])];
  let headers = cleanHeaders(options.headers);
  let body: Uint8Array | undefined =
    typeof options.body === "string" ? new TextEncoder().encode(options.body) : options.body;
  const redirects: string[] = [];
  let current = url;
  for (let hop = 0; ; hop++) {
    const target = await checkUrl(current, {
      allowHosts: allow,
      allowedSchemes: schemes,
      ...(options.resolver ? { resolver: options.resolver } : {}),
      timeoutMs: deadline - Date.now(),
    });
    const res = await oneRequest(target, method, headers, body, deadline, maxBytes, options.ca);
    const loc = res.headers.location;
    if (!REDIRECT_STATUSES.has(res.status) || !loc) {
      return makeResponse(res, current, target.ip, redirects);
    }
    if (hop >= maxRedirects) throw new TooManyRedirectsError(`more than ${maxRedirects} redirects`);
    let next: URL;
    try {
      next = new URL(loc.trim(), current);
    } catch {
      throw new BlockedURLError("redirect Location is not a valid URL");
    }
    if (target.scheme === "https" && next.protocol === "http:" && !options.allowHttpsDowngrade) {
      throw new BlockedURLError("redirect from https to http is not allowed");
    }
    if (next.origin !== new URL(current).origin) {
      headers = headers.filter(([n]) => !SENSITIVE_HEADERS.has(n.toLowerCase()));
    }
    if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST")) {
      method = method === "HEAD" ? "HEAD" : "GET";
      body = undefined;
      headers = headers.filter(([n]) => n.toLowerCase() !== "content-type");
    }
    redirects.push(next.href);
    current = next.href;
  }
}
