import { isIPv4, isIPv6 } from "node:net";

type Range4 = readonly [number, number, string];
type Range6 = readonly [bigint, number, string];

function v4(s: string): number {
  const n = parseIPv4(s);
  if (n === null) throw new Error("bad constant " + s);
  return n;
}
function v6(s: string): bigint {
  const n = parseIPv6(s);
  if (n === null) throw new Error("bad constant " + s);
  return n;
}

/** Strict dotted-quad parser. Returns the address as an unsigned 32-bit number. */
export function parseIPv4(s: string): number | null {
  if (!isIPv4(s)) return null;
  return s.split(".").reduce((acc, p) => acc * 256 + Number(p), 0);
}

/** Parse any IPv6 text form (including an embedded dotted IPv4 tail) to a 128-bit bigint. */
export function parseIPv6(input: string): bigint | null {
  if (!isIPv6(input)) return null;
  let s = input;
  const last = s.lastIndexOf(":");
  const tail = s.slice(last + 1);
  if (tail.includes(".")) {
    const n = parseIPv4(tail);
    if (n === null) return null;
    s = s.slice(0, last + 1) + Math.floor(n / 65536).toString(16) + ":" + (n % 65536).toString(16);
  }
  let groups: string[];
  if (s.includes("::")) {
    const [h, t] = s.split("::") as [string, string];
    const hg = h ? h.split(":") : [];
    const tg = t ? t.split(":") : [];
    groups = [...hg, ...Array<string>(8 - hg.length - tg.length).fill("0"), ...tg];
  } else {
    groups = s.split(":");
  }
  if (groups.length !== 8) return null;
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n);
}

const V4_BLOCKED: readonly Range4[] = [
  [v4("169.254.169.254"), 32, "cloud metadata"],
  [v4("168.63.129.16"), 32, "cloud metadata"],
  [v4("0.0.0.0"), 8, "unspecified"],
  [v4("10.0.0.0"), 8, "private"],
  [v4("100.64.0.0"), 10, "shared address space (CGNAT)"],
  [v4("127.0.0.0"), 8, "loopback"],
  [v4("169.254.0.0"), 16, "link-local"],
  [v4("172.16.0.0"), 12, "private"],
  [v4("192.0.0.0"), 24, "reserved"],
  [v4("192.0.2.0"), 24, "documentation"],
  [v4("192.88.99.0"), 24, "reserved"],
  [v4("192.168.0.0"), 16, "private"],
  [v4("198.18.0.0"), 15, "benchmarking"],
  [v4("198.51.100.0"), 24, "documentation"],
  [v4("203.0.113.0"), 24, "documentation"],
  [v4("224.0.0.0"), 4, "multicast"],
  [v4("255.255.255.255"), 32, "broadcast"],
  [v4("240.0.0.0"), 4, "reserved"],
];

const V6_BLOCKED: readonly Range6[] = [
  [v6("::"), 128, "unspecified"],
  [v6("::1"), 128, "loopback"],
  [v6("fd00:ec2::254"), 128, "cloud metadata"],
  [v6("64:ff9b:1::"), 48, "local-use NAT64"],
  [v6("100::"), 64, "discard-only"],
  [v6("2001::"), 32, "Teredo"],
  [v6("2001:2::"), 48, "benchmarking"],
  [v6("2001:10::"), 28, "reserved"],
  [v6("2001:20::"), 28, "reserved"],
  [v6("2001::"), 23, "IETF protocol assignments"],
  [v6("2001:db8::"), 32, "documentation"],
  [v6("3fff::"), 20, "documentation"],
  [v6("fc00::"), 7, "unique local"],
  [v6("fe80::"), 10, "link-local"],
  [v6("fec0::"), 10, "site-local"],
  [v6("ff00::"), 8, "multicast"],
];

const V6_EMBED_LOW32: readonly Range6[] = [
  [v6("::ffff:0:0"), 96, "IPv4-mapped"],
  [v6("::ffff:0:0:0"), 96, "IPv4-translated"],
  [v6("64:ff9b::"), 96, "NAT64"],
  [v6("::"), 96, "IPv4-compatible"],
];
const V6_6TO4: Range6 = [v6("2002::"), 16, "6to4"];
const V6_GLOBAL: Range6 = [v6("2000::"), 3, "global"];

export function in4(addr: number, base: number, len: number): boolean {
  if (len === 0) return true;
  const shift = 2 ** (32 - len);
  return Math.floor(addr / shift) === Math.floor(base / shift);
}

export function in6(addr: bigint, base: bigint, len: number): boolean {
  const shift = BigInt(128 - len);
  return addr >> shift === base >> shift;
}

export function formatIPv4(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

function reason4(n: number): string | null {
  for (const [base, len, reason] of V4_BLOCKED) if (in4(n, base, len)) return reason;
  return null;
}

function reason6(n: bigint): string | null {
  for (const [base, len, reason] of V6_BLOCKED) if (in6(n, base, len)) return reason;
  for (const [base, len, kind] of V6_EMBED_LOW32) {
    if (in6(n, base, len)) {
      const inner = Number(n & 0xffffffffn);
      const r = reason4(inner);
      return r ? `${r} (${kind} ${formatIPv4(inner)})` : null;
    }
  }
  if (in6(n, V6_6TO4[0], V6_6TO4[1])) {
    const inner = Number((n >> 80n) & 0xffffffffn);
    const r = reason4(inner);
    return r ? `${r} (6to4 ${formatIPv4(inner)})` : null;
  }
  if (!in6(n, V6_GLOBAL[0], V6_GLOBAL[1])) return "reserved";
  return null;
}

/** Return why an address is blocked, or null for a public unicast address. Throws TypeError on bad input. */
export function blockedReason(ip: string): string | null {
  let s = ip.trim();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  if (s.includes("%")) throw new TypeError("IPv6 zone ids are not supported");
  const n4 = parseIPv4(s);
  if (n4 !== null) return reason4(n4);
  const n6 = parseIPv6(s);
  if (n6 !== null) return reason6(n6);
  throw new TypeError(`not an IP address: ${JSON.stringify(ip)}`);
}

/** True if a fetch must not connect to this address. */
export function isBlockedIp(ip: string): boolean {
  return blockedReason(ip) !== null;
}

/** Canonical text form, used to compare addresses. */
export function canonicalIp(ip: string): string {
  let s = ip.trim();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const n4 = parseIPv4(s);
  if (n4 !== null) return formatIPv4(n4);
  const n6 = parseIPv6(s);
  if (n6 === null) throw new TypeError(`not an IP address: ${JSON.stringify(ip)}`);
  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) groups.push(((n6 >> BigInt(i * 16)) & 0xffffn).toString(16));
  // RFC 5952 compression of the longest zero run.
  let best = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== "0") {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === "0") j++;
    if (j - i > bestLen && j - i > 1) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  if (best < 0) return groups.join(":");
  return groups.slice(0, best).join(":") + "::" + groups.slice(best + bestLen).join(":");
}

export interface Network {
  version: 4 | 6;
  base: number | bigint;
  len: number;
}

/** Parse "10.0.0.0/8", "::1" or "fd00::/8". Returns null if it is not an address or network. */
export function parseNetwork(entry: string): Network | null {
  let s = entry.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const [addr, lenText] = s.split("/", 2) as [string, string | undefined];
  const n4 = parseIPv4(addr);
  if (n4 !== null) {
    const len = lenText === undefined ? 32 : Number(lenText);
    if (!Number.isInteger(len) || len < 0 || len > 32) return null;
    return { version: 4, base: n4, len };
  }
  const n6 = parseIPv6(addr);
  if (n6 !== null) {
    const len = lenText === undefined ? 128 : Number(lenText);
    if (!Number.isInteger(len) || len < 0 || len > 128) return null;
    return { version: 6, base: n6, len };
  }
  return null;
}

export function networkContains(net: Network, ip: string): boolean {
  const n4 = parseIPv4(ip);
  if (n4 !== null) return net.version === 4 && in4(n4, net.base as number, net.len);
  const n6 = parseIPv6(ip);
  if (n6 !== null) return net.version === 6 && in6(n6, net.base as bigint, net.len);
  return false;
}

const NUMERIC_PART = /^(?:0[xX][0-9a-fA-F]*|[0-9]+)$/;

/**
 * Parse the IPv4 forms browsers and inet_aton accept: 2130706433, 0x7f.1, 0177.0.0.1.
 * Returns null when the host is not numeric, throws RangeError when it is numeric but ambiguous.
 */
export function parseIPv4Legacy(host: string): number | null {
  let parts = host.split(".");
  if (parts.length > 1 && parts[parts.length - 1] === "") parts = parts.slice(0, -1);
  if (parts.length === 0 || !parts.every((p) => NUMERIC_PART.test(p))) return null;
  if (parts.length > 4) throw new RangeError(`ambiguous numeric host: ${host}`);
  const nums = parts.map((p) => {
    let n: number;
    if (p.slice(0, 2).toLowerCase() === "0x") n = p.length === 2 ? 0 : parseInt(p.slice(2), 16);
    else if (p.length > 1 && p[0] === "0") {
      if (!/^[0-7]+$/.test(p)) throw new RangeError(`ambiguous numeric host: ${host}`);
      n = parseInt(p, 8);
    } else n = parseInt(p, 10);
    return n;
  });
  const head = nums.slice(0, -1);
  const last = nums[nums.length - 1] as number;
  if (head.some((n) => n > 255) || last >= 256 ** (5 - nums.length)) {
    throw new RangeError(`numeric host out of range: ${host}`);
  }
  let value = last;
  head.forEach((n, i) => {
    value += n * 2 ** (8 * (3 - i));
  });
  return value;
}
