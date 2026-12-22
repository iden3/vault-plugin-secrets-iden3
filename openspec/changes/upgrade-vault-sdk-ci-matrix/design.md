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

- New tests beyond the `import` integration test, the `move` destination
  regression tests, the concurrency unit tests, the Ed25519 import unit
  test and the reserved-field unit tests.

- Changes to plugin code, paths or storage format, other than the `move`
  destination checks, per-key locking of mutating handlers, the Ed25519
  import check, the reserved metadata fields, and the
  `backendHelp` text correction (Vault encrypts stored
  entries, but the plugin handles plaintext private keys).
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

### Validate the move destination before any write

`handleMove` strips the `<mount>/keys/` prefix from `dest`, writes the
entry at the destination and deletes the source, with no other checks.
That loses a key in three ways: a move to the same key (the delete removes
the entry just written), a move onto an existing key (its material is
overwritten), and a non-canonical destination (`old_keys/` or `/key2` is
stored literally, where clients cannot address it, or aliases the source
on a path-normalizing storage backend).

After the prefix strip and before any write, `handleMove` checks, in order:

1. The destination key is canonical: split on `/`, every segment is
   non-empty and is neither `.` nor `..`. This refuses an empty key, a
   leading or trailing `/`, `//`, and any `.` or `..` segment, a bare `.`
   included (`path.Clean(".")` is `.`, so a `path.Clean` comparison alone
   would let it through).
2. The destination differs from the source key (plain string compare; the
   source comes from the route and is already canonical).
3. No entry exists at the destination (`Storage.Get`). If an entry exists
   and its bytes equal the source entry's bytes, the request is a retry of
   a move whose source delete failed: skip the write, delete the source
   and return success. Any other entry at the destination is refused.

Each failure returns `logical.ErrorResponse` (HTTP 400), the same kind of
refusal `new` and `import` use for an existing key; check 3 uses their
text, "key already exists". Check 2 must run before check 3: in a
same-key move the destination entry is the source entry, so check 3's
identical-bytes branch would delete the only copy.
Alternatives: normalize the destination silently (rejected by the user:
the plugin would store a different key than the client sent), or treat a
same-key move as a no-op success (rejected: the client would assume the
source path is now free).

Unit tests create the backend with `Factory(ctx, logical.TestBackendConfig())`
(which has no storage) and give each request of a case the same
separately allocated `*logical.InmemStorage` in `req.Storage`, with
`MountPoint` set, so they run in
`go test ./...` without a Vault server and fail on the old code. The
integration tests cover a subset on both Vault versions (same key,
occupied destination, trailing slash, free destination; task 2.6); the
empty, `//`, `.` and `..` destinations and the failed-delete retry are
unit tests only.

### Validate Ed25519 import against its seed

`normalizeEd25519Key` checks only that the key is 64 bytes. It will also
compare the key with `ed25519.NewKeyFromSeed(key.Seed())` and return an
error when they differ, which `handleImport` already turns into an error
response ("key check failed: ..."). Random keys from `ed25519.GenerateKey`
are always consistent, so `new` is unaffected. The import test derives its
expected `public_key` from the seed, not with `PrivateKey.Public()`, which
only copies the last 32 bytes.

### Reserve key fields in metadata

Metadata comes from three places: the extra fields of `new` and `import`,
and the whole body of a `keys` write. The read handler starts from the
stored metadata map and adds `public_key` and `key_type` (and
`private_key` for `private`), but it never removes a `private_key` that a
client stored as metadata, so a public read can return private material.
Two changes, per the user's decision:

- `new`, `import` and `keys` write refuse a reserved name
  (`private_key`, `public_key`, `key_type`) in metadata with an error
  response before any write. `new` takes `key_type` and `import` takes
  `key_type` and `private_key` as their own parameters, so only the
  remaining names count as metadata there.
- The public read deletes `private_key` from the metadata map before it
  builds the response, which also covers entries stored by earlier
  releases. Stored data is not rewritten.

Alternative: drop reserved fields silently. Rejected by the user: the
client gets no signal that part of its data was not stored.

### Serialize mutations per key with striped locks

The checks above read storage and then write it, and Vault runs plugin
requests in parallel, so two requests can pass the same check. The
backend gets a lock table from `locksutil.CreateLocks()` (256 striped
`sync.RWMutex`, keyed by a hash of the storage key). Every mutating
handler takes the write lock for its key from the first storage read to
the last write: `new`, `import`, `keys` write and delete, and `move`,
which takes the locks for both source and destination with
`locksutil.LocksForKeys` (deduplicated and always in table order, so two
moves in opposite directions cannot deadlock). Reads (`keys` read,
`private`, `sign`) and the existence check stay unlocked: they change
nothing, and a read during a move sees either the old or the new state.

The handlers are package functions today, with no access to backend
state. They become methods on `*backend`, which holds the lock table, and
`Factory` registers `b.handleX` instead of `handleX`. Behavior of each
handler is otherwise unchanged. Alternatives: a single global mutex
(rejected: serializes unrelated keys for no reason), or Vault storage
transactions (rejected: not every storage backend supports them through
the plugin `logical.Storage` interface).

The concurrency unit tests do not race two goroutines and hope they
overlap. Each test fixes one interleaving: request A runs against a
storage wrapper that, right after A's underlying `Get` of the contested
key returns (A has its snapshot), parks A until request B's handler call
has returned, or until a timeout of about 200 ms. Then A continues.

- Without locks, B always runs to completion between A's read and A's
  write, so A acts on a stale snapshot on every run, and the test fails
  every time.
- With locks, B blocks on the lock A holds, so B cannot return; the
  timeout releases A, A finishes and releases the lock, then B runs. The
  test passes every time.

Assertions do not depend on which request wins; they check the responses
and the final state together:

| A (parked after read) | B (runs in between) | must hold after both |
|---|---|---|
| `new` at P | `new` at P | exactly one success, the other "key already exists"; P holds the winner's key |
| `import` at P | `import` at P | same as above |
| `move` P→Q | `keys` metadata write at P with a distinct value | if the write succeeded, Q holds its value; if not, it returned "key not found"; P absent |
| `keys` metadata write at P | `keys` delete at P | if the delete succeeded, P is absent after both |
| `move` P→X | `new` at X | not both succeed; X holds the key of the one that did |
| `move` P→Q | `move` P→R | exactly one of Q and R holds the key; P absent |
| `move` P→X | `move` R→X | one succeeds, the other "key already exists"; the unmoved key is still at its source |

This covers every locked handler (`new`, `import`, `keys` write and
delete, `move`). The tests run under `go test -race`.

### Breaking changes section in README

The repo has no CHANGELOG file; goreleaser builds release notes from
commit messages. Per the user's decision, README.md gets a
`## Breaking changes` section, with one subsection per release, starting
with "Since v0.0.9". It lists each `move` refusal with an example request
and the error (and that a byte-identical destination completes a move),
the inconsistent Ed25519 import refusal, the reserved metadata field
refusal, the removal of stored `private_key` metadata from public reads, the Go 1.26 minimum to build from source, and that macOS release binaries need macOS 13 or later. The next
release tag is the user's choice, so the heading names the base version,
not the new one.

### README compatibility section

Add a `## Compatibility` section after the key-type list: lowest
supported Vault 1.18.0, the two versions CI tests against, Go 1.26 or
later to build from source, and macOS 13 or later for the macOS release
binaries. The section names the workflow file, and the
workflow's matrix comment names README.md, so an editor on either side
finds the other.

## Risks / Trade-offs

- [`move` is not atomic: the destination write can succeed and the source
  delete fail] → The client gets an error and the key is at both paths; a
  retry of the same move finishes it (check 3, identical bytes), per the
  user's decision.

- [Old Vault + new SDK is not a HashiCorp guarantee] → The 1.18.0 matrix
  job proves it for the lowest declared version on every run.
- [Go 1.26 floor breaks builders on older Go] → Documented in README and
  marked BREAKING in the proposal. Release binaries are unaffected by the
  Go floor.
- [Go 1.24.6 → 1.27.5 drops macOS 11 and 12] → Release binaries built with Go 1.27.5
  need macOS 13 or later (go.dev/doc/go1.27); v0.0.9 was built with Go
  1.24.6. README Compatibility and Breaking changes say so.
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
