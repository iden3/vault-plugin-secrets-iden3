# Proposal

## Why

The plugin pins `github.com/hashicorp/vault/sdk` v0.18.0, which pulls in
`github.com/docker/docker` v27.2.1 and triggers Dependabot alert #73
(GHSA-7cfq-22r6-qp73, high). The repo also does not state which Vault
versions it supports, and CI tests against only one old Vault (1.18.0).

## What Changes

- Upgrade `github.com/hashicorp/vault/sdk` v0.18.0 → v0.26.0 and
  `github.com/hashicorp/vault/api` v1.20.0 → v1.23.0 (latest releases).
- The upgrade raises the module's `go` directive to `1.26.0`, because
  sdk v0.26.0 requires it. Building the plugin from source then needs
  Go 1.26 or later. **BREAKING** for anyone who builds with Go < 1.26.
- Move the Go toolchain used by CI build, test and release from 1.24.6 to
  the latest stable Go, 1.27.5.
- Run the integration tests against two Vault versions: 1.18.0 (the lowest
  supported) and 2.2.3 (the latest release at the time of the change).
- Declare in README.md that the lowest supported Vault version is 1.18.0,
  and name both tested versions and the Go version needed to build.
- Confirm that `github.com/docker/docker` is no longer in the module graph,
  which resolves Dependabot alert #73. The plugin does not import Docker;
  sdk v0.26.0 already uses `github.com/moby/moby/api` and
  `github.com/moby/moby/client`, so no direct Docker → moby migration is
  needed in plugin code.
- Add an integration test for the `import` path, so the tests on both Vault
  versions cover every path the README documents.
- Fix a pre-existing bug: a `move` whose destination is the same key as
  its source wrote the entry and then deleted it, so the key was lost while
  the request reported success. Such a move now fails with an error
  response and leaves the key unchanged.
- No other change to the plugin's paths, request fields or responses.

## Capabilities

### New Capabilities

- `vault-compatibility`: which Vault server versions the plugin supports,
  how that support is declared and proved by CI, and the build and
  dependency constraints that come with it.

- `key-management`: how the plugin creates, imports, stores, moves and
  deletes keys, and which requests it refuses. This change adds only the
  same-key `move` rule.

### Modified Capabilities

(none)

## Impact

- `go.mod`, `go.sum`: direct and indirect dependency versions; `go`
  directive 1.24.0 → 1.26.0; `toolchain` line removed.
- `.github/workflows/build.yml`: `setup-go` version.
- `.github/workflows/integration_tests.yml`: Go image version, a Vault
  version matrix, cache key and restore key, `-count=1` on the integration
  `go test` commands, and fixes for the shellcheck findings `actionlint`
  reports in its `run:` steps.
- `README.md`: new compatibility section; the delete example uses the
  `bjjkeys` mount like the rest of the examples (it used `bjjsecret4`).
- Release binaries (goreleaser in `build.yml`) are built with Go 1.27.5.
- Plugin source: `handlers.go` (`handleMove`) only, for the same-key move
  fix. No other plugin code changes.
- Tests: a new integration test for the `import` path, which no test
  covered before, so both CI Vault versions exercise every documented path;
  a regression test for the same-key move.
