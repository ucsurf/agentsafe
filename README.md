# agentsafe

agentsafe is a small library of safe defaults for people who write tools for
AI agents and MCP servers. It ships the same four helpers in Python and in
TypeScript:

- `safe_fetch` / `safeFetch`: an HTTP client that will not fetch internal addresses.
- `safe_join` / `safeJoin` and `safe_open` / `safeOpen`: keep file access inside one directory.
- `check_origin_host` / `checkOriginHost`: Origin and Host checks for MCP Streamable HTTP, with ASGI and Node middleware.
- `new_session_id`, `validate_session_id`, `constant_time_equals`: session ids and token comparison.

The Python package uses only the standard library. The TypeScript package has
no runtime dependencies and needs Node 20 or newer.

## Why

Agent tools take input from a model, and the model takes input from whatever it
read last: a web page, an issue, a file. So a tool argument is untrusted input,
even when the person running the agent is not hostile. The same four mistakes
show up again and again in public advisories for agent tools and MCP servers:

1. **SSRF in fetch tools.** A "fetch this URL" tool reaches
   `169.254.169.254`, `localhost` or a private network. Blocklists get
   bypassed with `2130706433`, `0x7f.1`, `[::ffff:127.0.0.1]`, NAT64
   addresses, redirects, or DNS that answers differently the second time.
2. **Path traversal in file tools.** `../`, absolute paths, symlinks that point
   outside the allowed directory, and `startswith` checks that accept
   `/data-old` when only `/data` was allowed (CVE-2025-53109 and
   CVE-2025-53110 in the reference filesystem server).
3. **DNS rebinding against local HTTP servers.** A web page makes the browser
   talk to an MCP server on `localhost` because the server never looks at Origin
   or Host (CVE-2025-66414 and CVE-2025-66416 in the official SDKs, where the
   protection existed but was off by default).
4. **Weak session ids.** Short, guessable or unvalidated `Mcp-Session-Id`
   values, compared with `==`.

Each helper here does one of these jobs with the safe choice as the default, so
the easy path is also the correct one.

## Install

Once 0.1.0 is published to PyPI and npm, install with:

```sh
pip install agentsafe                # Python 3.10+
npm install @ucsurf/agentsafe        # Node 20+
```

To install from a checkout:

```sh
git clone https://github.com/ucsurf/agentsafe
pip install ./agentsafe/python            # Python 3.10+
cd agentsafe/ts && npm install && npm run build   # Node 20+
```

## Python

```python
from agentsafe import (
    BlockedAddressError, OriginHostMiddleware, localhost_policy,
    safe_fetch, safe_join, safe_open,
)

# A fetch tool
try:
    resp = safe_fetch(url, timeout=10, max_bytes=2_000_000)
    text = resp.text()
except BlockedAddressError as exc:
    text = f"refused: {exc.reason}"

# A file tool rooted at one directory
with safe_open("/srv/agent-files", user_path) as fh:
    data = fh.read()
path = safe_join("/srv/agent-files", "reports", user_name)   # resolved, inside the base

# An MCP server on localhost:8000 (Starlette, FastAPI or any ASGI app)
app.add_middleware(OriginHostMiddleware, policy=localhost_policy(8000))
```

## TypeScript

```ts
import {
  BlockedAddressError, localhostPolicy, originHostMiddleware,
  safeFetch, safeJoin, safeOpen,
} from "@ucsurf/agentsafe";

const res = await safeFetch(url, { timeoutMs: 10_000, maxBytes: 2_000_000 });
const text = res.text();

const fh = await safeOpen("/srv/agent-files", userPath);       // FileHandle
const p = safeJoin("/srv/agent-files", "reports", userName);

app.use(originHostMiddleware(localhostPolicy(8000)));         // Express
// node:http: const guard = originHostMiddleware(...); if (!guard(req, res)) return;
```

## What each helper does

### safe_fetch / safeFetch

- Only `http` and `https` unless you pass `allowed_schemes`.
- Rejects user info (`http://user:pass@host`, `http://good@evil`), backslashes,
  whitespace and control characters, and URLs without a `//host` part, so
  different URL parsers cannot disagree about the host.
- Resolves the name once per hop and connects to that address. For HTTPS, SNI
  and certificate checks still use the hostname. A second DNS answer is never
  asked for, which is what DNS rebinding needs.
- Every resolved address must be public, not just the first one.
- Blocks loopback, private, link-local, CGNAT, multicast, broadcast,
  documentation, benchmarking, reserved and unspecified ranges for IPv4 and
  IPv6, plus IPv6 forms that carry an IPv4 address (IPv4-mapped,
  IPv4-compatible, NAT64 `64:ff9b::/96`, 6to4) when the inner address is
  blocked, Teredo, the local-use NAT64 prefix, and anything outside
  `2000::/3`.
- Reads `2130706433`, `0x7f.1` and `0177.0.0.1` the way `inet_aton` and
  browsers do, then checks the real address.
- Blocks cloud metadata by address (`169.254.169.254`, `fd00:ec2::254`,
  `168.63.129.16`) and by name (`metadata.google.internal` and any
  `.internal`, `.local`, `.localhost`, `.home.arpa` name, `localhost`,
  `metadata`, `instance-data`).
- Follows redirects itself (default 5) and checks every hop. Drops
  `Authorization`, `Cookie` and `Proxy-Authorization` when a redirect changes
  origin. Refuses https to http redirects unless you allow them.
- One deadline covers DNS, connect, redirects and the body, so a server that
  sends one byte per second still times out.
- Stops reading at `max_bytes` (default 10 MiB) whatever the `Content-Length`
  header says, and asks for `identity` encoding so a small compressed body
  cannot expand.
- `allow_hosts` takes hostnames, IPs or CIDRs that skip the address checks.
  It is meant for local development and tests.
- Errors: `BlockedURLError`, `BlockedAddressError` (with `host`, `address`,
  `reason`), `TooManyRedirectsError`, `ResponseTooLargeError`,
  `FetchTimeoutError`, `FetchError`. All derive from `AgentSafeError`.

`check_url` / `checkUrl` runs the same checks without connecting and returns
the address it would use. `is_blocked_ip` / `isBlockedIp` and
`blocked_reason` / `blockedReason` classify a single address.

### safe_join / safeJoin, safe_open / safeOpen

- Rejects absolute paths, any `..` component, NUL bytes, backslashes, drive
  letters and UNC paths in every part.
- Resolves symlinks and checks that the result is the base or below it by
  comparing path components, never string prefixes.
- `safe_open` refuses symlinks anywhere below the base and only returns
  regular files. In Python on Linux, macOS and BSD it walks the path one
  directory at a time with `O_NOFOLLOW` relative to the previous directory, so a
  directory swapped for a symlink after the check makes the open fail. New
  files get mode `0600` by default.

### check_origin_host / checkOriginHost

- You must list the Host values you serve (`localhost:8000`, `localhost:*`,
  or `localhost` for any port). An empty list is an error, not "allow all".
- A Host that is not listed gets 403, a missing, duplicate or malformed Host
  gets 400.
- An Origin that is present must match: either an explicit `allowed_origins`
  list, or by default an origin whose host and port are in the Host list.
  `null`, wildcards and origins with a path are refused. As the MCP
  transport spec asks, an invalid Origin gets 403.
- Requests without Origin are accepted by default because non-browser MCP
  clients do not send one. Set `allow_missing_origin=False` to require it.
- `localhost_policy(port)` covers `localhost`, `127.0.0.1` and `[::1]`.
- Python: `OriginHostMiddleware` for any ASGI app, including WebSocket scopes.
  TypeScript: `originHostMiddleware` works as Express middleware or as a guard
  in a plain `node:http` handler, and reads raw headers so duplicate Host
  headers are seen.

### Session ids

- `new_session_id()` returns 32 random bytes from the OS CSPRNG as base64url
  (43 characters, 256 bits). Less than 16 bytes is refused.
- `validate_session_id(s)` accepts only base64url characters and a length
  between 22 and 256. It checks the shape; look the id up in your store.
- `constant_time_equals(a, b)` compares tokens without an early exit.

## Demo

`python examples/demo.py` from the repository root:

```text
BlockedAddressError: blocked destination 169.254.169.254: cloud metadata
BlockedAddressError: blocked destination 2130706433 (127.0.0.1): loopback
BlockedAddressError: blocked destination ::ffff:10.0.0.1: private (IPv4-mapped 10.0.0.1)
BlockedAddressError: blocked destination 64:ff9b::a9fe:a9fe: cloud metadata (NAT64 169.254.169.254)
BlockedAddressError: blocked destination metadata.google.internal: blocked hostname
BlockedURLError: scheme 'file' is not allowed
BlockedURLError: credentials in the URL are not allowed
allowed  'notes/today.md'
UnsafePathError: '../../etc/passwd': '..' is not allowed in path parts
UnsafePathError: '/etc/passwd': absolute paths are not allowed
UnsafePathError: 'C:\\Windows\\win.ini': backslashes are not allowed in path parts
200 ok {'host': 'localhost:8000'}
403 Host not allowed {'host': 'attacker.example:8000', 'origin': 'http://attacker.example:8000'}
403 Origin not allowed {'host': 'localhost:8000', 'origin': 'https://evil.example'}
new session id: 43 chars, valid = True
'../../x' valid = False
```

## Tests

Both suites read the same regression cases from `testdata/cases.json`. Network
tests start servers on `127.0.0.1` and use fake resolvers, so they never reach
the internet. Cases are modelled on public advisories, including
GHSA-w48q-cv73-mx4w (CVE-2025-66414), GHSA-9h52-p55h-vw2f (CVE-2025-66416),
GHSA-q66q-fx2p-7w4m (CVE-2025-53109), GHSA-hc55-p739-j48w (CVE-2025-53110),
GHSA-8fxj-2g9q-8fjw (CVE-2025-65513), GHSA-78xj-cgh5-2h22 (CVE-2023-42282),
GHSA-2p57-rm9w-gvfp (CVE-2024-29415), GHSA-pch5-whg9-qr2r (CVE-2021-28918),
GHSA-p8p7-x288-28g6 (CVE-2023-28155), GHSA-74fj-2j2h-c42q (CVE-2022-0155) and
GHSA-pw2r-vq6v-hr8c (CVE-2022-0536).

```sh
make test    # both languages
make lint    # ruff and tsc --noEmit
```

## Limits

- These helpers reduce risk in your own code. They do not sandbox a tool and
  they do not replace network egress rules. If you can, also block metadata
  and private ranges at the firewall.
- `safe_fetch` ignores proxy environment variables and does not do HTTP/2 or
  decompression. If you route through a proxy, the proxy has to enforce the
  same rules.
- DNS resolution in Python runs in a helper thread so the deadline holds; a
  resolver that hangs keeps that thread alive until the system call returns.
- Pinning picks the first allowed address. There is no fallback to other
  addresses when that one is down.
- Python `safe_fetch` is synchronous. Call it from a thread in async code.
- `safe_join` is a check at one point in time. If someone else can write
  inside the base directory, use `safe_open`. On Windows, and in the
  TypeScript version (Node has no `openat`), `safe_open` opens the last
  component with `O_NOFOLLOW` where available and then verifies the opened file
  against a fresh lookup instead of walking directory handles, which narrows
  the race but does not close it.
- Path checks do not know about Windows reserved names (`CON`, `NUL`) or
  case-insensitive file systems. `..` is rejected even when it would stay
  inside the base.
- The Origin check trusts the Host header the server sees. Behind a reverse
  proxy, list the public host names, and make sure the proxy passes Host
  through unchanged.
- Session id helpers do not store or expire sessions.

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

If this tool helps you, you can support the work on [Buy Me a Coffee](https://buymeacoffee.com/ucsurf).
