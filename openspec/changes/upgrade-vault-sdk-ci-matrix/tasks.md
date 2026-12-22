# Tasks

## 1. Dependencies

- [ ] 1.1 Run `go get github.com/hashicorp/vault/sdk@v0.26.0 github.com/hashicorp/vault/api@v1.23.0` and `go mod tidy`; verify go.mod lists sdk v0.26.0, api v1.23.0, `go 1.26.0` and no `toolchain` line
- [ ] 1.2 Verify `go build ./...`, `go vet ./...` and `go test -race ./...` pass with Go 1.27.5
- [ ] 1.3 Verify staticcheck `-checks SA1019 ./...` reports no deprecated API use
- [ ] 1.4 Verify `go mod graph | grep 'github.com/docker/docker@'` prints nothing, and `go list -m all` shows `github.com/moby/moby/api` and `github.com/moby/moby/client` (Dependabot #73)

## 2. CI workflows

- [ ] 2.1 In `.github/workflows/build.yml`, set `setup-go` `go-version` to `"1.27.5"`; verify with `actionlint`
- [ ] 2.2 In `.github/workflows/integration_tests.yml`, set the container image to `golang:1.27.5`, add `strategy.fail-fast: false` and `matrix.vault: ["1.18.0", "2.2.3"]`, set the service image to `hashicorp/vault:${{ matrix.vault }}`, and put the Go version in the cache key; verify with `actionlint`
- [ ] 2.3 Run the integration workflow steps locally against Vault 2.2.x (plugin register and mount via the same `curl` calls, then both `go test` commands); verify all tests pass

## 3. Documentation

- [ ] 3.1 Add a `## Compatibility` section to README.md: lowest supported Vault 1.18.0, CI-tested versions 1.18.0 and 2.2.3, Go 1.26 or later to build, and a pointer to `.github/workflows/integration_tests.yml`; verify the versions match the workflow matrix

## 4. Integration check

- [ ] 4.1 Verify that every version named in README.md, go.mod and both workflows agrees with the spec (Vault 1.18.0 and 2.2.3, Go 1.27.5 in CI, `go 1.26.0` in go.mod)

## Workflow follow-up

- Push the branch and open a PR; confirm both Vault matrix jobs and the build job pass on GitHub Actions.
- After merge, confirm Dependabot alert #73 closes.
- Archive the change.
