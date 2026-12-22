package vault_plugin_secrets_bjj_test

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

func TestReservedMetadataFieldsAreRefused(t *testing.T) {
	ethKey := "052e6bb7a24a3e0eb049d5dff3125cc52285252f33022ce8d150fcf6784a5a73"
	testCases := []struct {
		name string
		path string
		data map[string]any
	}{
		{name: "keys write private_key", path: "keys/key8",
			data: map[string]any{"private_key": "00"}},
		{name: "keys write public_key", path: "keys/key8",
			data: map[string]any{"public_key": "00"}},
		{name: "keys write key_type", path: "keys/key8",
			data: map[string]any{"key_type": "ethereum"}},
		{name: "new private_key", path: "new/key9",
			data: map[string]any{"key_type": "ethereum", "private_key": "00"}},
		{name: "new public_key", path: "new/key9",
			data: map[string]any{"key_type": "ethereum", "public_key": "abc"}},
		{name: "import public_key", path: "import/key9",
			data: map[string]any{"key_type": "ethereum",
				"private_key": ethKey, "public_key": "abc"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBackend(t)
			storage := &logical.InmemStorage{}
			newTestKey(t, b, storage, "key8")
			key8Before := storedValue(t, storage, "key8")

			resp, err := doRequest(t, b, storage, logical.UpdateOperation,
				tc.path, tc.data)

			require.NoError(t, err)
			require.NotNil(t, resp)
			require.True(t, resp.IsError(), "want error response, got %v", resp)
			require.Equal(t, key8Before, storedValue(t, storage, "key8"))
			require.Nil(t, storedValue(t, storage, "key9"))
		})
	}
}

func TestPublicReadDropsStoredPrivateKeyMetadata(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key8")
	resp, err := doRequest(t, b, storage, logical.ReadOperation,
		"private/key8", nil)
	require.NoError(t, err)
	realPrivate := resp.Data["private_key"]

	// An entry written by an earlier release, before reserved names were
	// refused: its metadata holds a private_key.
	entry, err := logical.StorageEntryJSON("key8", map[string]any{
		"key_material": realPrivate,
		"key_type":     "ethereum",
		"extra":        map[string]any{"private_key": "leaked", "note": "x"},
	})
	require.NoError(t, err)
	require.NoError(t, storage.Put(t.Context(), entry))

	resp, err = doRequest(t, b, storage, logical.ReadOperation,
		"keys/key8", nil)
	require.NoError(t, err)
	require.NotContains(t, resp.Data, "private_key")
	require.Equal(t, "x", resp.Data["note"])

	resp, err = doRequest(t, b, storage, logical.ReadOperation,
		"private/key8", nil)
	require.NoError(t, err)
	require.Equal(t, realPrivate, resp.Data["private_key"])
}
