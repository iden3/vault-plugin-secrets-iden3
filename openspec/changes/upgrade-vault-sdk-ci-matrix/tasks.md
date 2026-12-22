# Tasks

## 1. Dependencies

- [ ] 1.1 Run `go get github.com/hashicorp/vault/sdk@v0.26.0 github.com/hashicorp/vault/api@v1.23.0` and `go mod tidy`; verify go.mod lists sdk v0.26.0, api v1.23.0, `go 1.26.0` and no `toolchain` line
- [ ] 1.2 Verify `go build ./...`, `go vet ./...` and `go test -race ./...` pass with Go 1.27.5, and `GOTOOLCHAIN=go1.26.0 go build ./...` passes (the declared minimum)
- [ ] 1.3 Verify staticcheck `-checks SA1019 ./...` reports no deprecated API use
- [ ] 1.4 Verify `go mod graph | grep 'github.com/docker/docker@'` prints nothing, and `go list -m all` shows `github.com/moby/moby/api` and `github.com/moby/moby/client` (Dependabot #73)

## 2. Integration tests

- [ ] 2.1 Add an integration test in the root package that imports a known private key of each type (`babyjubjub`, `ethereum`, `ed25519`) through `<mount>/import/<path>`, reads it through `keys` and `private`, and compares the two response maps separately: both have `key_type` and a `public_key` derived locally from the same key (for `ed25519`, from the seed with `ed25519.NewKeyFromSeed`), only `private` has `private_key` (lowercase hex), and `keys` has no `private_key`; verify it passes against the local Vault dev server and skips when `VAULT_ADDR` is unset

- [ ] 2.2 Turn the handlers into methods on `*backend`, add a `locksutil.CreateLocks()` lock table to `backend`, and register `b.handleX` in `Factory`, with no behavior change yet; verify `go build ./...`, `go vet ./...` and the existing tests pass
- [ ] 2.3 Write table-driven unit tests first: the backend from `Factory(ctx, logical.TestBackendConfig())`, one separately allocated `*logical.InmemStorage` per case set on every request's `Storage`, requests with `MountPoint` set so the prefix check passes, and `move` cases for the same key, an occupied destination, and the destinations `keys/` (empty), `keys/old_keys/`, `keys//key2`, `keys/./key2`, `keys/../key2`, `keys/.`, plus a free destination that must succeed; for each refused case assert `resp.IsError()` with a nil Go error and byte-identical source and destination entries afterwards; add a retry case: `InmemStorage.FailDelete(true)` makes the first move return a Go error with both entries present, then after `FailDelete(false)` the retry succeeds and only the destination remains; verify the refused cases fail on the unchanged `handleMove`
- [ ] 2.4 Add the three checks to `handleMove` (canonical destination by segments: no empty, `.` or `..` segment; destination differs from source; destination empty, or byte-identical to the source, in which case delete the source and succeed; "key already exists" otherwise), all before any write; verify the 2.3 tests pass and `go test -race ./...` passes
- [ ] 2.5 Write concurrency unit tests with a storage wrapper that parks request A right after its underlying `Get` of the contested key returns, until request B's handler call has returned or about 200 ms pass; implement the seven A/B workloads and order-independent assertions from the design's table (new/new, import/import, move vs metadata write, metadata write vs delete, move vs new, move/move to distinct destinations, move/move to one destination); verify every workload fails on every run without locks (run with `-count=20`), then take the per-key write lock in `new`, `import`, `keys` write and delete, and both keys via `locksutil.LocksForKeys` in `move`, from first read to last write, and verify they pass under `go test -race -count=20 ./...`
- [ ] 2.6 Add integration test cases for a same-key move, a move onto an existing key and a move to `<mount>/keys/old_keys/`, each checking the error response and unchanged `key_type` and `public_key`, and keep the existing move-to-a-free-key case; rebuild the plugin, register its new SHA-256 and run `vault plugin reload` on the local dev server first, then verify the case passes there
- [ ] 2.7 Write a unit test first: `import` of an `ed25519` key with a valid seed and an unrelated last 32 bytes must return an error response and store nothing; verify it fails on the old code; then make `normalizeEd25519Key` compare the key with `ed25519.NewKeyFromSeed(seed)` and verify the test and `go test -race ./...` pass
- [ ] 2.8 Write unit tests first: a `keys` write with `private_key`, `public_key` or `key_type`, a `new` with `private_key` or `public_key`, and an `import` with `public_key` each return an error response and leave storage unchanged; a stored entry whose metadata holds `private_key` (seeded directly in `InmemStorage`) is read through `keys` without `private_key` and through `private` with the real key; verify they fail on the old code, then add the reserved-name check to the three handlers and the filter to the public read, and verify `go test -race ./...` passes

## 3. CI workflows

- [ ] 3.1 In `.github/workflows/build.yml`, set `setup-go` `go-version` to `"1.27.5"`; verify `actionlint .github/workflows/build.yml` exits 0
- [ ] 3.2 In `.github/workflows/integration_tests.yml`, set the container image to `golang:1.27.5`, add `strategy.fail-fast: false` and `matrix.vault: ["1.18.0", "2.2.3"]` with a comment that README.md and the `vault-compatibility` spec name the same versions, set the service image to `hashicorp/vault:${{ matrix.vault }}`, put `go1.27.5` in both the cache `key` and `restore-keys`, and add `-count=1` to both `go test` commands; verify the diff shows each of these
- [ ] 3.3 Fix the shellcheck findings `actionlint` reports in `integration_tests.yml` (quote `$GITHUB_WORKSPACE`, `${VAULT_ADDR}` and `${VAULT_IDEN3_PATH}`; replace the backtick `export PLUGIN_SHA256=...` with a separate `$(...)` assignment); verify bare `actionlint` exits 0 for all workflows
- [ ] 3.4 Run the integration workflow steps locally against a fresh Vault 2.2.x dev server (plugin register and mount via the same `curl` calls, then both `go test -count=1` commands); verify all tests pass

## 4. Documentation

- [ ] 4.1 Add a `## Compatibility` section to README.md: lowest supported Vault 1.18.0, CI-tested versions 1.18.0 and 2.2.3, Go 1.26 or later to build, macOS 13 or later for the macOS release binaries, and a pointer to `.github/workflows/integration_tests.yml`; verify the versions match the workflow matrix
- [ ] 4.2 Fix the README delete example to use the `bjjkeys` mount (`vault delete bjjkeys/keys/old_keys/key3`), so it deletes the key the move example created; verify no `bjjsecret4` remains in README.md
- [ ] 4.3 Add a `## Breaking changes` section to README.md with a "Since v0.0.9" list: the three `move` refusals (and that a byte-identical destination completes the move), the inconsistent Ed25519 import refusal and the reserved metadata field refusal, each with an example request and its error, that public `keys` reads no longer return a `private_key` stored as metadata, the Go 1.26 minimum to build from source, and the macOS 13 minimum for release binaries; verify each entry matches a `key-management` or `vault-compatibility` requirement
- [ ] 4.4 Correct `backendHelp` in `factory.go`: Vault encrypts the stored entries, but the plugin handles plaintext private keys while it generates, imports, signs and returns them; rebuild the plugin, register its new SHA-256 and run `vault plugin reload` on the local dev server, then verify `vault path-help` on the mount shows the new text

## 5. Integration check

- [ ] 5.1 Verify that every version named in README.md, go.mod and both workflows agrees with the spec (Vault 1.18.0 and 2.2.3, Go 1.27.5 in CI, `go 1.26.0` in go.mod)

## Workflow follow-up

- Push the branch and open a PR; confirm both Vault matrix jobs and the build job pass on GitHub Actions.
- After merge, confirm Dependabot alert #73 closes.
- Archive the change.
