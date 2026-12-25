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
- Fix pre-existing `move` bugs that lose keys while the request reports
  success. **BREAKING**: `move` now fails with an error response, and
  changes nothing, when the destination is the same key as the source,
  holds a different entry ("key already exists"), or is not a canonical
  key (empty, a leading or trailing `/`, `//`, or a `.` or `..` segment).
  A destination that holds a byte-identical entry (a retry after a failed
  source delete) completes the move: the source is deleted and the request
  succeeds.
- Fix a pre-existing import gap. **BREAKING**: `import` of an `ed25519` key
  whose public half does not match its seed now fails; before, it stored
  the key and reported the wrong `public_key`.
- Fix a pre-existing leak: a client could store `private_key` as metadata
  through `keys`, and public `keys` reads then returned it. **BREAKING**:
  metadata writes (`keys`, and the extra fields of `new` and `import`) now
  fail when they use a reserved name (`private_key`, `public_key`,
  `key_type`), and public reads drop any stored `private_key` metadata.
- Fix a pre-existing race: concurrent requests that change the same key
  (`move`, `new`, `import`, `keys` write and delete) could overwrite or
  delete a key another request had just stored. Mutating requests now run
  one at a time per key.
- List every breaking change since v0.0.9 in a new README section.
- No other change to the plugin's paths, request fields or responses.

## Capabilities

### New Capabilities

- `vault-compatibility`: which Vault server versions the plugin supports,
  how that support is declared and proved by CI, and the build and
  dependency constraints that come with it.

- `key-management`: how the plugin creates, imports, stores, moves and
  deletes keys, and which requests it refuses. This change adds the `move`
  destination rules, the Ed25519 import check, the reserved metadata
  fields, the public-read `private_key` filter, per-key serialization of
  mutating requests and the README breaking-changes list.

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
- `README.md`: new compatibility and breaking-changes sections; the delete
  example uses the
  `bjjkeys` mount like the rest of the examples (it used `bjjsecret4`).
- Release binaries (goreleaser in `build.yml`) are built with Go 1.27.5.
  **BREAKING** for macOS: they need macOS 13 or later (Go 1.25 dropped
  macOS 11 and Go 1.27 dropped macOS 12; v0.0.9 was built with Go 1.24.6).
- Plugin source: `handlers.go` (handlers become `*backend` methods, `move`
  destination checks, per-key locks, the seed check in
  `normalizeEd25519Key`, reserved metadata fields and the public-read
  filter) and `factory.go` (registers the
  methods and creates the lock table; `backendHelp` no longer claims the
  plugin never sees unencrypted key material).
- Tests: a new integration test for the `import` path, which no test
  covered before, so both CI Vault versions exercise every documented path;
  regression tests for the `move` destination checks; concurrency unit
  tests for per-key locking; a unit test for the Ed25519 import check;
  unit tests for reserved metadata fields and the public-read filter.
