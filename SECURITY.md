# Security

agentsafe is a library of input checks for agent tools and MCP servers. It
makes network connections only when your code calls `safe_fetch` /
`safeFetch`, and only to the URL you pass and the redirects it follows. It does
not read environment variables, `.env` files or credentials, and it does not
send anything anywhere on its own.

## Supported versions

Only the latest release receives security fixes. Before 1.0, that is the
newest 0.x release. Python and TypeScript packages share a version number.

## Reporting a vulnerability

Please report vulnerabilities privately:

- GitHub private vulnerability reporting on this repository (Security tab,
  "Report a vulnerability"), or
- email to info@uc.surf

Include the language and version, the call you made, and the smallest input
that shows the problem (a URL, a path, a set of headers). Do not open a public
issue for an unfixed vulnerability.

We acknowledge reports within 3 business days and aim to share an assessment
within 10 days. Fixes are released for both languages at the same time, with
a GitHub security advisory and credit if you want it.

Things that count: a URL or redirect chain that makes `safe_fetch` connect to
an address the README says is blocked, a way to make it send `Authorization`
or `Cookie` to another origin, a body or time limit that does not hold, a path
that `safe_join` or `safe_open` accepts but that resolves outside the base,
headers that pass `check_origin_host` with a Host or Origin that is not
allowed, a Python and TypeScript result that differ for the same input, or a
predictable session id.

Things that do not count: behaviour listed under Limits in the README, attacks
that need you to put the target in `allow_hosts`, and issues in code that
does not call these helpers.
