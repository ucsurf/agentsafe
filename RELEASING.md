# Releasing

The release workflow (`.github/workflows/release.yml`) runs when a GitHub
release is published, or when started manually with `workflow_dispatch`.
Both jobs publish the package, including on a manual run. Use a release tag
that matches the package versions, for example `v0.1.0`.

- `pypi` runs in the `pypi` environment and publishes `agentsafe` using PyPI
  trusted publishing (OIDC). No token is stored for PyPI.
- `npm` runs in the `npm` environment and publishes `@ucsurf/agentsafe` with
  provenance.

npm only lets you configure a trusted publisher for a package that already
exists. For the first npm publish, add a temporary `NPM_TOKEN` secret to the
GitHub `npm` environment. It is passed only to the publish step as
`NODE_AUTH_TOKEN`. After that publish, revoke the npm token and delete the
secret from the environment. In the npm package settings, add a GitHub Actions
trusted publisher for `ucsurf/agentsafe`, workflow `release.yml`, environment
`npm`, and allow direct publishing with `npm publish`.

When `NPM_TOKEN` is empty or deleted, the workflow removes the token settings
and publishes through OIDC. Provenance is enabled in both cases.

Configure the PyPI pending publisher for `agentsafe` with owner `ucsurf`,
repository `agentsafe`, workflow `release.yml` and environment `pypi`.
