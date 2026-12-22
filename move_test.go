package vault_plugin_secrets_bjj_test

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

func TestMoveRefusesUnsafeDestinations(t *testing.T) {
	testCases := []struct {
		name string
		dest string
	}{
		{name: "same key", dest: testMount + "keys/key2"},
		{name: "occupied destination", dest: testMount + "keys/key1"},
		{name: "empty key", dest: testMount + "keys/"},
		{name: "trailing slash", dest: testMount + "keys/old_keys/"},
		{name: "double slash", dest: testMount + "keys//key2"},
		{name: "dot segment", dest: testMount + "keys/./key2"},
		{name: "dot-dot segment", dest: testMount + "keys/../key2"},
		{name: "bare dot", dest: testMount + "keys/."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBackend(t)
			storage := &logical.InmemStorage{}
			newTestKey(t, b, storage, "key1")
			newTestKey(t, b, storage, "key2")
			key1Before := storedValue(t, storage, "key1")
			key2Before := storedValue(t, storage, "key2")

			resp, err := doRequest(t, b, storage, logical.UpdateOperation,
				"move/key2", map[string]any{"dest": tc.dest})

			require.NoError(t, err)
			require.NotNil(t, resp)
			require.True(t, resp.IsError(), "want error response, got %v", resp)
			require.Equal(t, key1Before, storedValue(t, storage, "key1"))
			require.Equal(t, key2Before, storedValue(t, storage, "key2"))
			keys, err := storage.List(t.Context(), "")
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"key1", "key2"}, keys)
		})
	}
}

func TestMoveOccupiedDestinationError(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key1")
	newTestKey(t, b, storage, "key2")

	resp, err := doRequest(t, b, storage, logical.UpdateOperation,
		"move/key2", map[string]any{"dest": testMount + "keys/key1"})

	require.NoError(t, err)
	require.Equal(t, logical.ErrorResponse("key already exists"), resp)
}

func TestMoveToFreeDestination(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key2")
	before := storedValue(t, storage, "key2")

	resp, err := doRequest(t, b, storage, logical.UpdateOperation,
		"move/key2", map[string]any{"dest": testMount + "keys/old_keys/key3"})

	require.NoError(t, err)
	require.Nil(t, resp)
	require.Nil(t, storedValue(t, storage, "key2"))
	require.Equal(t, before, storedValue(t, storage, "old_keys/key3"))
}

func TestMoveRetryAfterFailedDelete(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key2")
	before := storedValue(t, storage, "key2")

	storage.FailDelete(true)
	_, err := doRequest(t, b, storage, logical.UpdateOperation,
		"move/key2", map[string]any{"dest": testMount + "keys/key3"})
	require.Error(t, err)
	require.Equal(t, before, storedValue(t, storage, "key2"))
	require.Equal(t, before, storedValue(t, storage, "key3"))

	storage.FailDelete(false)
	resp, err := doRequest(t, b, storage, logical.UpdateOperation,
		"move/key2", map[string]any{"dest": testMount + "keys/key3"})
	require.NoError(t, err)
	require.Nil(t, resp)
	require.Nil(t, storedValue(t, storage, "key2"))
	require.Equal(t, before, storedValue(t, storage, "key3"))
}
