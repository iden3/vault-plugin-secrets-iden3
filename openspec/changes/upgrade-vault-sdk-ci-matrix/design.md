# Design

## Context

See proposal.md for the motivation. Facts found before writing this design:

- A scratch copy upgraded to sdk v0.26.0 and api v1.23.0 builds, passes
  `go vet` and staticcheck `SA1019` (deprecated API use) with no plugin
  code changes.
- In that copy, the root and `cmd/` integration tests pass against a local
  Vault 2.2.2 dev server. The CI `curl` calls that register the plugin
  (`PUT /v1/sys/plugins/catalog/<name>` with `"type":0`) and mount it
  (`POST /v1/sys/mounts/iden3`) return 204 on Vault 2.2.2.
- After `go mod tidy`, go.mod has `go 1.26.0` and no `toolchain` line, and
  `go mod graph` has no `github.com/docker/docker` entry. The SDK reaches
  Docker types through `github.com/moby/moby/api` v1.56.0 and
  `github.com/moby/moby/client` v0.6.0.
- The official `golang` Docker images set `GOTOOLCHAIN=local`, so the
  current `golang:1.24.6` CI image cannot build a module that declares
  `go 1.26.0`.
- `golang:1.27.5` and `hashicorp/vault:2.2.3` images exist on Docker Hub.
  The latest Vault release is v2.2.3 (2026-12-21); the latest Go is 1.27.5.

## Goals / Non-Goals

**Goals:**

- One version of each dependency and toolchain, pinned to an exact patch
  release, so CI runs are reproducible.
- Integration tests prove the declared Vault range at both ends.

**Non-Goals:**

- New unit tests beyond the one `import` integration test.

- Changes to plugin code, paths or storage format, other than the
  same-key `move` fix.
- Testing every Vault minor version between 1.18.0 and 2.2.3.
- Upgrading GitHub Actions (`actions/checkout`, `setup-go`, `cache`,
  `goreleaser-action`) or the `ubuntu-22.04` runner.
- Removing the legacy `TLSProviderFunc` setup in `main.go`, or moving to
  `plugin.ServeMultiplex`.

## Decisions

### Keep the `go` directive at the minimum the SDK needs (1.26.0)

The `go` line states the lowest Go that can build the module. sdk v0.26.0
requires 1.26.0, so that is the floor. Raising it to 1.27 would block
builders on Go 1.26 for no gain. CI uses 1.27.5 separately.
Alternative: set `go 1.27.5` to match CI. Rejected: it narrows who can
build without adding anything.

No `toolchain` line: `go mod tidy` drops it, and with `GOTOOLCHAIN=local`
in the CI image a `toolchain` line would have no effect.

### Pin exact versions in CI

`setup-go` uses `go-version: "1.27.5"`, the integration job uses image
`golang:1.27.5`, and Vault images use exact tags (`1.18.0`, `2.2.3`), not
`latest` or `2.2`. Alternative: floating tags. Rejected: a new upstream
release would change CI results without a commit, and README would no
longer name the version that CI really tests.

### Vault version matrix on the existing integration job

Add `strategy.matrix.vault: ["1.18.0", "2.2.3"]` with
`fail-fast: false`, and set the service image to
`hashicorp/vault:${{ matrix.vault }}`. GitHub Actions evaluates `matrix`
in `services.*.image`. `fail-fast: false` lets the run show the result for
both versions when one fails. Alternative: two copies of the job.
Rejected: duplicated steps drift apart.

On GitHub-hosted runners each matrix job gets its own VM and Docker
daemon, so the service volume `vault_plugins` and host port 8200 are not
shared between jobs. A plain local `act` run starts both jobs in parallel
on one daemon, where they collide on port 8200 and on the unprefixed
`vault_plugins` volume. Run one version at a time locally:
`act --matrix vault:<version>`.

A YAML comment beside `matrix.vault` says that README.md and the
`vault-compatibility` spec name the same versions and must change with it.

### Disable the Go test result cache for integration tests

Both integration `go test` commands get `-count=1`. The root suite uses
only cacheable flags and reads the same environment values in both matrix
jobs, so without `-count=1` a job that restores the other job's
`~/.cache/go-build` can print `ok (cached)` without contacting its own
Vault server. That would let one Vault version pass on the other's result.
The compile cache stays shared. Alternative: separate cache keys per Vault
version. Rejected: it duplicates the compile cache and still replays
results on a re-run of the same job.

### Name the cache key and restore key per Go version

The `actions/cache` key becomes
`${{ runner.os }}-go1.27.5-${{ hashFiles('**/go.sum') }}` and
`restore-keys` becomes `${{ runner.os }}-go1.27.5-`. A cache saved by Go
1.24 then never restores into Go 1.27, and a `go.sum` change still falls
back to the last Go 1.27.5 cache. Matrix jobs share the key; with
`-count=1` that shares only compiled packages and modules, which are the
same for both jobs.

### Fix actionlint findings in the integration workflow

`actionlint` exits non-zero on the current `integration_tests.yml`: six
shellcheck findings (SC2086 unquoted variables, SC2006 backticks, SC2155
`export` with command substitution) in the `safe.directory`, plugin
register and mount steps. The project rule is to run `actionlint` after a
workflow edit and fix what it reports, so this change quotes those
variables and replaces the backticks with a separate assignment and
`$(...)`. The requests that the steps send do not change.

### Refuse a move to the same key

`handleMove` strips the `<mount>/keys/` prefix from `dest` and then writes
the entry at the destination and deletes the source. When both are the
same storage key, the delete removes the entry it just wrote. The fix
compares the two keys after the prefix strip, with `path.Clean` on both
for the comparison only (so `key2` and `./key2` match), and returns
`logical.ErrorResponse` before any write. An error response, not a Go
error, because this is a client mistake (HTTP 400), and it matches how
`new` and `import` refuse an existing key. Alternative: treat it as a
no-op success. Rejected: a client that asked to move a key and got
success would assume the source path is now free.

A unit test calls the backend's `move` path through `logical.TestBackendConfig`
and in-memory storage, so it runs in `go test ./...` without a Vault server
and fails on the old code. The integration test covers the same case on
both Vault versions.

### README compatibility section

Add a `## Compatibility` section after the key-type list: lowest
supported Vault 1.18.0, the two versions CI tests against, and Go 1.26 or
later to build from source. The section names the workflow file, and the
workflow's matrix comment names README.md, so an editor on either side
finds the other.

## Risks / Trade-offs

- [Old Vault + new SDK is not a HashiCorp guarantee] → The 1.18.0 matrix
  job proves it for the lowest declared version on every run.
- [Go 1.26 floor breaks builders on older Go] → Documented in README and
  marked BREAKING in the proposal. Release binaries are unaffected.
- [Vault versions between 1.18.0 and 2.2.3 are not tested] → The plugin
  uses only storage, response-wrap and seal-wrap features that exist in
  the whole range; testing both ends is the agreed scope.
- [`2.2.3` gets old] → Pinned on purpose; a later change bumps the matrix,
  README.md and the `vault-compatibility` spec together (the spec names the
  Vault and Go versions in its requirements).

## Migration Plan

Merge as one PR. Release a new tag so goreleaser publishes binaries built
with Go 1.27.5. Operators replace the plugin binary, register the new
SHA-256 and run `vault plugin reload`, as README already describes.
Rollback: the same three steps with the previous release binary (restore
it, register its SHA-256, run `vault plugin reload`). Storage format does not
change, so rollback is safe.
