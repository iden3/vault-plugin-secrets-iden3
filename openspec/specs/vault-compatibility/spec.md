# vault-compatibility Specification

## Purpose

Defines which Vault server versions the plugin supports, how the project
declares and proves that support, and the build and dependency constraints
that come with it.

## Requirements

### Requirement: Declared minimum Vault version
The README SHALL state that the lowest supported Vault server version is
1.18.0. The README SHALL list every Vault version that CI integration
tests run against.

#### Scenario: Reader checks support
- **WHEN** a reader opens README.md
- **THEN** it states that Vault 1.18.0 is the lowest supported version
- **AND** it lists Vault 1.18.0 and 2.2.3 as the versions CI tests against

#### Scenario: README and CI agree
- **WHEN** the Vault versions in the CI integration test configuration are compared with the versions README.md lists as tested
- **THEN** the two sets are equal

### Requirement: Integration tests on the minimum and the latest Vault
CI SHALL run the full integration test suite once against Vault 1.18.0 and
once against Vault 2.2.3, on every push to `main` and on every pull
request. A failure against either version SHALL fail the CI run.

#### Scenario: Both versions run
- **WHEN** a pull request is opened or a commit is pushed to `main`
- **THEN** the integration tests run against Vault 1.18.0
- **AND** the integration tests run against Vault 2.2.3

#### Scenario: One version fails
- **WHEN** the integration tests pass on Vault 2.2.3 but fail on Vault 1.18.0
- **THEN** the CI run reports a failure

### Requirement: Plugin behavior is the same on every supported Vault
On every supported Vault version, the plugin SHALL register, mount and
serve the `new`, `import`, `keys`, `private`, `sign` and `move` paths
with the same request fields and response data as before this change,
except the `move` refusals, the inconsistent Ed25519 import refusal, the
reserved metadata field refusal and the removal of `private_key` from
public reads that the `key-management` spec defines.

#### Scenario: Key lifecycle on each version
- **GIVEN** the plugin is registered and mounted on Vault 1.18.0 or Vault 2.2.3
- **WHEN** a client creates a key, reads it, signs data with it, moves it to a free, canonical destination key and deletes it
- **THEN** every call succeeds and returns the same fields as on the previous release

#### Scenario: Import on each version
- **GIVEN** the plugin is registered and mounted on Vault 1.18.0 or Vault 2.2.3
- **WHEN** a client imports a known, valid private key of type `babyjubjub`, `ethereum` or `ed25519` (for `ed25519`, a seed followed by its own public key) through `import`, then reads it through `keys` and `private`
- **THEN** both responses have `key_type` equal to the imported type and `public_key` equal to the public key derived from that private key
- **AND** the `private` response has `private_key` equal to the imported key in lowercase hex
- **AND** the `keys` response has no `private_key` field

### Requirement: Supported build toolchain
The plugin SHALL build from source with Go 1.26.0 or later. CI build,
test and release jobs SHALL use Go 1.27.5. The README SHALL state the
minimum Go version needed to build.

#### Scenario: Build with the minimum Go
- **WHEN** a developer runs `go build ./...` with Go 1.26.0
- **THEN** the build succeeds

#### Scenario: CI toolchain
- **WHEN** the build or integration workflow runs
- **THEN** it compiles and tests the plugin with Go 1.27.5

### Requirement: No vulnerable Docker module in the dependency graph
The module graph SHALL NOT contain `github.com/docker/docker`, so the
plugin is not affected by Dependabot alert #73 (GHSA-7cfq-22r6-qp73).

#### Scenario: Module graph check
- **WHEN** `go mod graph` runs on the repository
- **THEN** no line names `github.com/docker/docker`
