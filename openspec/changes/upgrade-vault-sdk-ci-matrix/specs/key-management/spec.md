# Spec Delta

## Purpose

Defines how the plugin creates, imports, stores, moves and deletes keys at
the paths a mount exposes, and which requests it refuses.

## ADDED Requirements

### Requirement: Move to the same key is refused
A `move` request whose destination resolves to the same storage key as
its source SHALL fail with an error response and SHALL leave the stored
key unchanged.

#### Scenario: Destination equals source
- **GIVEN** a key exists at `<mount>/keys/key2`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/key2`
- **THEN** the request fails with an error response
- **AND** a read of `<mount>/keys/key2` returns the same `key_type` and `public_key` as before the request

#### Scenario: Destination is a different key
- **GIVEN** a key exists at `<mount>/keys/key2` and no key exists at `<mount>/keys/key3`
- **WHEN** a client writes `<mount>/move/key2` with `dest=<mount>/keys/key3`
- **THEN** the request succeeds
- **AND** the key is readable at `<mount>/keys/key3` and no longer at `<mount>/keys/key2`
