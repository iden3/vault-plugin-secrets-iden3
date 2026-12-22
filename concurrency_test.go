package vault_plugin_secrets_bjj_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/require"
)

// parkingStorage parks the first Get of key after the underlying read has
// returned, until release is closed or parkTimeout passes. This fixes the
// interleaving: request B runs to completion between A's read and A's
// write, unless a lock held by A keeps B waiting.
type parkingStorage struct {
	logical.Storage
	key     string
	armed   atomic.Bool
	parked  chan struct{}
	release chan struct{}
}

const parkTimeout = 200 * time.Millisecond

func newParkingStorage(inner logical.Storage, key string) *parkingStorage {
	s := &parkingStorage{
		Storage: inner,
		key:     key,
		parked:  make(chan struct{}),
		release: make(chan struct{}),
	}
	s.armed.Store(true)
	return s
}

func (s *parkingStorage) Get(ctx context.Context,
	key string) (*logical.StorageEntry, error) {

	entry, err := s.Storage.Get(ctx, key)
	if key == s.key && s.armed.CompareAndSwap(true, false) {
		close(s.parked)
		select {
		case <-s.release:
		case <-time.After(parkTimeout):
		}
	}
	return entry, err
}

type result struct {
	resp *logical.Response
	err  error
}

func (r result) ok() bool {
	return r.err == nil && (r.resp == nil || !r.resp.IsError())
}

type request struct {
	op   logical.Operation
	path string
	data map[string]any
}

// interleave runs a until it parks on its read of contestedKey, then runs b
// to completion, then lets a continue.
func interleave(t *testing.T, b logical.Backend, storage logical.Storage,
	contestedKey string, a, bReq request) (result, result) {

	t.Helper()
	parking := newParkingStorage(storage, contestedKey)
	var resA, resB result
	var wg sync.WaitGroup
	wg.Go(func() {
		resA.resp, resA.err = doRequest(t, b, parking, a.op, a.path, a.data)
	})
	select {
	case <-parking.parked:
	case <-time.After(5 * time.Second):
		t.Fatal("request A never read the contested key")
	}
	wg.Go(func() {
		resB.resp, resB.err = doRequest(t, b, storage, bReq.op, bReq.path,
			bReq.data)
		close(parking.release)
	})
	wg.Wait()
	return resA, resB
}

func isKeyExists(r result) bool {
	return r.err == nil && r.resp != nil && r.resp.IsError() &&
		r.resp.Error().Error() == "key already exists"
}

func TestConcurrentNewAtOnePath(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newReq := request{op: logical.UpdateOperation, path: "new/key5",
		data: map[string]any{"key_type": "ethereum"}}

	resA, resB := interleave(t, b, storage, "key5", newReq, newReq)

	require.True(t, resA.ok() != resB.ok(),
		"want exactly one success: A=%v B=%v", resA, resB)
	require.True(t, isKeyExists(resA) || isKeyExists(resB))
	require.NotNil(t, storedValue(t, storage, "key5"))
}

func TestConcurrentImportAtOnePath(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	keyA := "052e6bb7a24a3e0eb049d5dff3125cc52285252f33022ce8d150fcf6784a5a73"
	keyB := "1b0f3cbc9e4f0b9a5d2f8e7c6b5a4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e"
	importReq := func(priv string) request {
		return request{op: logical.UpdateOperation, path: "import/key5",
			data: map[string]any{"key_type": "ethereum", "private_key": priv}}
	}

	resA, resB := interleave(t, b, storage, "key5",
		importReq(keyA), importReq(keyB))

	require.True(t, resA.ok() != resB.ok(),
		"want exactly one success: A=%v B=%v", resA, resB)
	winner := keyA
	if resB.ok() {
		winner = keyB
	}
	resp, err := doRequest(t, b, storage, logical.ReadOperation,
		"private/key5", nil)
	require.NoError(t, err)
	require.Equal(t, winner, resp.Data["private_key"])
}

func TestConcurrentMoveAndMetadataWrite(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key2")

	resMove, resWrite := interleave(t, b, storage, "key2",
		request{op: logical.UpdateOperation, path: "move/key2",
			data: map[string]any{"dest": testMount + "keys/key3"}},
		request{op: logical.UpdateOperation, path: "keys/key2",
			data: map[string]any{"note": "updated"}})

	require.True(t, resMove.ok(), "move: %v", resMove)
	require.Nil(t, storedValue(t, storage, "key2"))
	resp, err := doRequest(t, b, storage, logical.ReadOperation,
		"keys/key3", nil)
	require.NoError(t, err)
	if resWrite.ok() {
		require.Equal(t, "updated", resp.Data["note"],
			"a successful metadata write was lost")
	} else {
		require.NoError(t, resWrite.err)
		require.True(t, resWrite.resp.IsError())
		require.EqualError(t, resWrite.resp.Error(), "key not found")
	}
}

func TestConcurrentMetadataWriteAndDelete(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key2")

	_, resDelete := interleave(t, b, storage, "key2",
		request{op: logical.UpdateOperation, path: "keys/key2",
			data: map[string]any{"note": "updated"}},
		request{op: logical.DeleteOperation, path: "keys/key2"})

	require.True(t, resDelete.ok(), "delete: %v", resDelete)
	require.Nil(t, storedValue(t, storage, "key2"),
		"a deleted key came back")
}

func TestConcurrentMoveAndNewAtDestination(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key2")
	moved := storedValue(t, storage, "key2")

	resMove, resNew := interleave(t, b, storage, "key3",
		request{op: logical.UpdateOperation, path: "move/key2",
			data: map[string]any{"dest": testMount + "keys/key3"}},
		request{op: logical.UpdateOperation, path: "new/key3",
			data: map[string]any{"key_type": "ethereum"}})

	require.False(t, resMove.ok() && resNew.ok(),
		"both the move and the new key claim key3")
	if resMove.ok() {
		require.Equal(t, moved, storedValue(t, storage, "key3"))
	} else {
		require.Equal(t, moved, storedValue(t, storage, "key2"))
	}
}

func TestConcurrentMovesOfOneKey(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key2")

	interleave(t, b, storage, "key2",
		request{op: logical.UpdateOperation, path: "move/key2",
			data: map[string]any{"dest": testMount + "keys/key3"}},
		request{op: logical.UpdateOperation, path: "move/key2",
			data: map[string]any{"dest": testMount + "keys/key4"}})

	require.Nil(t, storedValue(t, storage, "key2"))
	key3 := storedValue(t, storage, "key3")
	key4 := storedValue(t, storage, "key4")
	require.True(t, (key3 == nil) != (key4 == nil),
		"want exactly one destination to hold the key")
}

func TestConcurrentMovesToOneDestination(t *testing.T) {
	b := newTestBackend(t)
	storage := &logical.InmemStorage{}
	newTestKey(t, b, storage, "key1")
	newTestKey(t, b, storage, "key2")
	key1 := storedValue(t, storage, "key1")
	key2 := storedValue(t, storage, "key2")

	res1, res2 := interleave(t, b, storage, "key3",
		request{op: logical.UpdateOperation, path: "move/key1",
			data: map[string]any{"dest": testMount + "keys/key3"}},
		request{op: logical.UpdateOperation, path: "move/key2",
			data: map[string]any{"dest": testMount + "keys/key3"}})

	require.True(t, res1.ok() != res2.ok(),
		"want exactly one success: 1=%v 2=%v", res1, res2)
	if res1.ok() {
		require.True(t, isKeyExists(res2))
		require.Equal(t, key1, storedValue(t, storage, "key3"))
		require.Equal(t, key2, storedValue(t, storage, "key2"))
	} else {
		require.True(t, isKeyExists(res1))
		require.Equal(t, key2, storedValue(t, storage, "key3"))
		require.Equal(t, key1, storedValue(t, storage, "key1"))
	}
}
