package vault_plugin_secrets_bjj_test

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	iden3 "github.com/iden3/vault-plugin-secrets-iden3"
	"github.com/stretchr/testify/require"
)

const testMount = "iden3/"

func newTestBackend(t *testing.T) logical.Backend {
	t.Helper()
	b, err := iden3.Factory(t.Context(), logical.TestBackendConfig())
	require.NoError(t, err)
	return b
}

func doRequest(t *testing.T, b logical.Backend, storage logical.Storage,
	op logical.Operation, reqPath string,
	data map[string]any) (*logical.Response, error) {

	t.Helper()
	return b.HandleRequest(t.Context(), &logical.Request{
		Operation:  op,
		Path:       reqPath,
		Data:       data,
		Storage:    storage,
		MountPoint: testMount,
	})
}

func newTestKey(t *testing.T, b logical.Backend, storage logical.Storage,
	keyPath string) {

	t.Helper()
	resp, err := doRequest(t, b, storage, logical.UpdateOperation,
		"new/"+keyPath, map[string]any{"key_type": "ethereum"})
	require.NoError(t, err)
	require.False(t, resp != nil && resp.IsError(), "new %s: %v", keyPath, resp)
}

// storedValue returns the raw stored entry, or nil when there is none.
func storedValue(t *testing.T, storage logical.Storage, key string) []byte {
	t.Helper()
	entry, err := storage.Get(t.Context(), key)
	require.NoError(t, err)
	if entry == nil {
		return nil
	}
	return entry.Value
}
