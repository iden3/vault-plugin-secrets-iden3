# Spec Delta

## Purpose

Defines how the plugin creates, imports, stores, moves and deletes keys at
the paths a mount exposes, and which requests it refuses.

## ADDED Requirements

### Requirement: Move to the same key is refused
A `move` request whose destination is the same key as its source SHALL
fail with an error response and SHALL leave the stored key unchanged.

#### Scenario: Destination equals source
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/key2`
- **THEN** the request fails with an error response
- **AND** a read of `<mount>/keys/key2` returns the same `key_type` and `public_key` as before the request

### Requirement: Move onto an existing key is refused
A `move` request whose destination already holds a key SHALL fail with
the error response "key already exists" and SHALL leave both the source
and the destination key unchanged.

#### Scenario: Destination holds another key
- **GIVEN** keys exist at `<mount>/keys/key1` and `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key1` with `dest=<mount>/keys/key2`
- **THEN** the request fails with the error response "key already exists"
- **AND** reads of `<mount>/keys/key1` and `<mount>/keys/key2` return the same `key_type` and `public_key` as before the request

#### Scenario: Destination is free
- **GIVEN** a key exists at `<mount>/keys/key2` and no key exists at `<mount>/keys/key3`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/key3`
- **THEN** the request succeeds
- **AND** the key is readable at `<mount>/keys/key3` and no longer at `<mount>/keys/key2`

### Requirement: Move to a non-canonical destination is refused
After the `<mount>/keys/` prefix is removed, a `move` destination SHALL be
a non-empty relative key with no leading or trailing `/`, no empty
segment (`//`) and no `.` or `..` segment. Any other destination SHALL
fail with an error response before any storage write, and the source key
SHALL stay unchanged.

#### Scenario: Trailing slash
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/old_keys/`
- **THEN** the request fails with an error response
- **AND** `<mount>/keys/key2` is still readable with the same `key_type` and `public_key`

#### Scenario: Aliases of the source key
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest` set to `<mount>/keys//key2` or `<mount>/keys/./key2`
- **THEN** the request fails with an error response
- **AND** `<mount>/keys/key2` is still readable with the same `key_type` and `public_key`

#### Scenario: Empty destination key
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/`
- **THEN** the request fails with an error response
- **AND** `<mount>/keys/key2` is still readable

### Requirement: Concurrent mutations of one key are serialized
Requests that change a key (`new`, `import`, a write or delete at `keys`,
and `move` for both its source and destination) SHALL run one at a time
for that key, so that each request sees the effect of the one before it.
No request SHALL overwrite or delete a key that another request stored
after this request read its state.

#### Scenario: Concurrent moves of one key
- **GIVEN** a key exists at `<mount>/keys/key2` and no keys exist at `<mount>/keys/key3` and `<mount>/keys/key4`
- **WHEN** two clients move `key2` to `key3` and to `key4` at the same time
- **THEN** exactly one of `<mount>/keys/key3` and `<mount>/keys/key4` holds the key
- **AND** `<mount>/keys/key2` no longer exists

#### Scenario: Concurrent moves to one destination
- **GIVEN** keys exist at `<mount>/keys/key1` and `<mount>/keys/key2` and no key exists at `<mount>/keys/key3`
- **WHEN** two clients move `key1` and `key2` to `key3` at the same time
- **THEN** one move succeeds and the other fails with "key already exists"
- **AND** the key that was not moved is still at its source path

### Requirement: Breaking changes are listed in README
README.md SHALL have a section that lists every behavior change since
release v0.0.9 that can break an existing client or build: each `move`
refusal above and the Go 1.26 minimum to build from source.

#### Scenario: Reader upgrades from v0.0.9
- **WHEN** a reader opens the breaking-changes section of README.md
- **THEN** it lists the same-key, occupied-destination and non-canonical-destination `move` refusals, each with an example request
- **AND** it states that building from source needs Go 1.26 or later
