# Tasks

## 1. Dependencies

- [ ] 1.1 Run `go get github.com/hashicorp/vault/sdk@v0.26.0 github.com/hashicorp/vault/api@v1.23.0` and `go mod tidy`; verify go.mod lists sdk v0.26.0, api v1.23.0, `go 1.26.0` and no `toolchain` line
- [ ] 1.2 Verify `go build ./...`, `go vet ./...` and `go test -race ./...` pass with Go 1.27.5, and `GOTOOLCHAIN=go1.26.0 go build ./...` passes (the declared minimum)
- [ ] 1.3 Verify staticcheck `-checks SA1019 ./...` reports no deprecated API use
- [ ] 1.4 Verify `go mod graph | grep 'github.com/docker/docker@'` prints nothing, and `go list -m all` shows `github.com/moby/moby/api` and `github.com/moby/moby/client` (Dependabot #73)

## 2. Integration tests

- [ ] 2.1 Add an integration test in the root package that imports a known private key of each type (`babyjubjub`, `ethereum`, `ed25519`) through `<mount>/import/<path>`, reads it through `keys` and `private`, and checks `key_type`, `private_key` and a `public_key` derived locally from the same key; verify it passes against the local Vault dev server and skips when `VAULT_ADDR` is unset

- [ ] 2.2 Make `handleMove` return an error response, before any write, when the destination resolves to the source key; add a unit test with in-memory storage that fails on the old code (key deleted) and passes on the new code (error response, key still readable); verify `go test -race ./...` passes
- [ ] 2.3 Add an integration test case that moves a key to itself and checks the error and that the key is still readable, and keeps the existing move-to-another-key case; verify it passes against the local Vault dev server

## 3. CI workflows

- [ ] 3.1 In `.github/workflows/build.yml`, set `setup-go` `go-version` to `"1.27.5"`; verify `actionlint .github/workflows/build.yml` exits 0
- [ ] 3.2 In `.github/workflows/integration_tests.yml`, set the container image to `golang:1.27.5`, add `strategy.fail-fast: false` and `matrix.vault: ["1.18.0", "2.2.3"]` with a comment that README.md and the `vault-compatibility` spec name the same versions, set the service image to `hashicorp/vault:${{ matrix.vault }}`, put `go1.27.5` in both the cache `key` and `restore-keys`, and add `-count=1` to both `go test` commands; verify the diff shows each of these
- [ ] 3.3 Fix the shellcheck findings `actionlint` reports in `integration_tests.yml` (quote `$GITHUB_WORKSPACE`, `${VAULT_ADDR}` and `${VAULT_IDEN3_PATH}`; replace the backtick `export PLUGIN_SHA256=...` with a separate `$(...)` assignment); verify bare `actionlint` exits 0 for all workflows
- [ ] 3.4 Run the integration workflow steps locally against Vault 2.2.x (plugin register and mount via the same `curl` calls, then both `go test -count=1` commands); verify all tests pass

## 4. Documentation

- [ ] 4.1 Add a `## Compatibility` section to README.md: lowest supported Vault 1.18.0, CI-tested versions 1.18.0 and 2.2.3, Go 1.26 or later to build, and a pointer to `.github/workflows/integration_tests.yml`; verify the versions match the workflow matrix
- [ ] 4.2 Fix the README delete example to use the `bjjkeys` mount (`vault delete bjjkeys/keys/old_keys/key3`), so it deletes the key the move example created; verify no `bjjsecret4` remains in README.md

## 5. Integration check

- [ ] 5.1 Verify that every version named in README.md, go.mod and both workflows agrees with the spec (Vault 1.18.0 and 2.2.3, Go 1.27.5 in CI, `go 1.26.0` in go.mod)

## Workflow follow-up

- Push the branch and open a PR; confirm both Vault matrix jobs and the build job pass on GitHub Actions.
- After merge, confirm Dependabot alert #73 closes.
- Archive the change.
