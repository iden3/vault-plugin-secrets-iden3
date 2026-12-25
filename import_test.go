package vault_plugin_secrets_bjj_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

func TestImportRefusesInconsistentEd25519Key(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 1
	key := ed25519.NewKeyFromSeed(seed)
	key[ed25519.SeedSize] ^= 0xff // corrupt the public half

	resp, err := doRequest(t, b, storage, logical.UpdateOperation,
		"import/key6", map[string]any{
			"key_type":    "ed25519",
			"private_key": hex.EncodeToString(key),
		})

	require.NoError(t, err)
	require.NotNil(t, resp)
	require.True(t, resp.IsError(), "want error response, got %v", resp)
	require.Nil(t, storedValue(t, storage, "key6"))
}

func TestImportAcceptsConsistentEd25519Key(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 1
	key := ed25519.NewKeyFromSeed(seed)

	resp, err := doRequest(t, b, storage, logical.UpdateOperation,
		"import/key7", map[string]any{
			"key_type":    "ed25519",
			"private_key": hex.EncodeToString(key),
		})
	require.NoError(t, err)
	require.Nil(t, resp)

	resp, err = doRequest(t, b, storage, logical.ReadOperation,
		"keys/key7", nil)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		resp.Data["public_key"])
}
