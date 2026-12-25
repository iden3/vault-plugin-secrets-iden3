# key-management Specification

## Purpose

Defines how the plugin creates, imports, stores, moves and deletes keys at
the paths a mount exposes, and which requests it refuses.

## Requirements

### Requirement: Move to the same key is refused
A `move` request whose destination is the same key as its source SHALL
fail with an error response and SHALL leave the stored key unchanged.

#### Scenario: Destination equals source
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/key2`
- **THEN** the request fails with an error response
- **AND** a read of `<mount>/keys/key2` returns the same `key_type` and `public_key` as before the request

### Requirement: Move onto an existing key is refused
A `move` request whose destination already holds a different entry than
the source SHALL fail with the error response "key already exists" and
SHALL leave both keys unchanged. When the destination is canonical (see
"Move to a non-canonical destination is refused"), is a different key
than the source, and holds an entry byte-identical to the source (a retry
after a move whose source delete failed), the request SHALL delete the
source and succeed.

#### Scenario: Destination holds another key
- **GIVEN** keys with different entries exist at `<mount>/keys/key1` and `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key1` with `dest=<mount>/keys/key2`
- **THEN** the request fails with the error response "key already exists"
- **AND** reads of `<mount>/keys/key1` and `<mount>/keys/key2` return the same `key_type` and `public_key` as before the request

#### Scenario: Retry after a failed source delete
- **GIVEN** a previous `move` of `key2` to `key3` wrote `<mount>/keys/key3` and then failed to delete `<mount>/keys/key2`, so both hold the same entry
- **WHEN** the client retries `<mount>/move/key2` with `dest=<mount>/keys/key3`
- **THEN** the request succeeds
- **AND** `<mount>/keys/key3` holds the key and `<mount>/keys/key2` no longer exists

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
- **WHEN** a client writes `<mount>/move/key2` with `dest` set to `<mount>/keys//key2`, `<mount>/keys/./key2` or `<mount>/keys/.`
- **THEN** the request fails with an error response
- **AND** `<mount>/keys/key2` is still readable with the same `key_type` and `public_key`

#### Scenario: Empty destination key
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/`
- **THEN** the request fails with an error response
- **AND** `<mount>/keys/key2` is still readable

### Requirement: Inconsistent Ed25519 import is refused
An `import` of an `ed25519` key whose last 32 bytes are not the public
key derived from its first 32 bytes (the seed) SHALL fail with an error
response, and no key SHALL be stored.

#### Scenario: Mismatched public half
- **GIVEN** no key exists at `<mount>/keys/key6`
- **WHEN** a client imports to `<mount>/import/key6` an `ed25519` key made of a valid seed followed by an unrelated 32-byte value
- **THEN** the request fails with an error response
- **AND** no key exists at `<mount>/keys/key6`

#### Scenario: Consistent key
- **GIVEN** no key exists at `<mount>/keys/key7`
- **WHEN** a client imports to `<mount>/import/key7` an `ed25519` key whose last 32 bytes are the public key of its seed, then reads `<mount>/keys/key7`
- **THEN** the import succeeds and the read returns `public_key` equal to the public key derived from the seed

### Requirement: Reserved fields are refused as metadata
Metadata SHALL NOT use the reserved field names `private_key`,
`public_key` and `key_type`. A metadata write to `keys` that has any of
them, a `new` request that has `private_key` or `public_key` beside
`key_type`, and an `import` request that has `public_key` SHALL fail with
an error response and store nothing.

#### Scenario: Read-modify-write of private data
- **GIVEN** a key exists at `<mount>/keys/key8`
- **WHEN** a client writes to `<mount>/keys/key8` the data it read from `<mount>/private/key8`
- **THEN** the request fails with an error response
- **AND** the stored metadata of `key8` is unchanged

#### Scenario: Extra field on new
- **WHEN** a client writes `<mount>/new/key9` with `key_type=ethereum` and `public_key=abc`
- **THEN** the request fails with an error response and no key exists at `<mount>/keys/key9`

### Requirement: Public reads never return private key material
A read of `<mount>/keys/<path>` SHALL NOT return a `private_key` field,
even when stored metadata contains one from before this change.

#### Scenario: Legacy metadata with private_key
- **GIVEN** a stored entry whose metadata contains a `private_key` field (written by an earlier release)
- **WHEN** a client reads `<mount>/keys/<path>`
- **THEN** the response has no `private_key` field
- **AND** a read of `<mount>/private/<path>` returns the key's real private key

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

#### Scenario: Concurrent creation at one path
- **GIVEN** no key exists at `<mount>/keys/key5`
- **WHEN** several clients write `<mount>/new/key5` at the same time
- **THEN** exactly one request succeeds and every other fails with "key already exists"
- **AND** `<mount>/keys/key5` holds the key the successful request created

#### Scenario: Metadata write during a move
- **GIVEN** a key exists at `<mount>/keys/key2` and no key exists at `<mount>/keys/key3`
- **WHEN** a client writes a distinct metadata value to `<mount>/keys/key2` while another client moves `key2` to `key3`
- **THEN** after both requests `<mount>/keys/key2` does not exist and `<mount>/keys/key3` holds the key
- **AND** if the metadata write succeeded, `<mount>/keys/key3` has its value; otherwise the write failed with "key not found"

#### Scenario: Delete during a metadata write
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client deletes `<mount>/keys/key2` while another client writes metadata to it
- **THEN** if the delete succeeded, `<mount>/keys/key2` does not exist after both requests

#### Scenario: Concurrent moves to one destination
- **GIVEN** keys with different entries exist at `<mount>/keys/key1` and `<mount>/keys/key2` and no key exists at `<mount>/keys/key3`
- **WHEN** two clients move `key1` and `key2` to `key3` at the same time
- **THEN** one move succeeds and the other fails with "key already exists"
- **AND** the key that was not moved is still at its source path

### Requirement: Breaking changes are listed in README
README.md SHALL have a section that lists every behavior change since
release v0.0.9 that can break an existing client or build: each `move`
refusal above, the inconsistent Ed25519 import refusal, the reserved
metadata field refusal, the removal of stored `private_key` metadata from
public `keys` reads, the Go 1.26 minimum to build from source, and the
macOS 13 minimum for release binaries.

#### Scenario: Reader upgrades from v0.0.9
- **WHEN** a reader opens the breaking-changes section of README.md
- **THEN** it lists the same-key, occupied-destination and non-canonical-destination `move` refusals, the inconsistent Ed25519 import refusal and the reserved metadata field refusal, each with an example request
- **AND** it states that public `keys` reads no longer return a `private_key` stored as metadata
- **AND** it states that building from source needs Go 1.26 or later and that macOS release binaries need macOS 13 or later
