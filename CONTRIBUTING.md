# Contributing

Small, focused changes are easiest to review.

```sh
make setup   # Python venv with pytest and ruff, npm install in ts/
make test
make lint
```

Both languages should behave the same. A change to what is blocked or allowed
needs a case in `testdata/cases.json` so both suites check it, plus code in
both `python/` and `ts/`. Tests must not touch the internet: use the local
test servers and fake resolvers.

Test data uses made-up values only: example.com and `.test` names,
documentation addresses, no real tokens. Run `make secrets` (needs gitleaks)
before you send a change. New regression cases may cite public advisories
only.

Please open an issue before starting anything bigger than a fix.

Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
