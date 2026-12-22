package vault_plugin_secrets_bjj_test

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMoveRefusals(t *testing.T) {
	vaultCli, mountPath := newVaultClient(t)

	newKey := func(t *testing.T) keyPath {
		kPath := keyPath{mountPath: mountPath, keyPath: randomString()}
		newRandomBJJKey(t, vaultCli, kPath, nil)
		t.Cleanup(func() {
			_, err := vaultCli.Logical().Delete(kPath.keys())
			if err != nil {
				t.Error(err)
			}
		})
		return kPath
	}

	src := newKey(t)
	other := newKey(t)

	testCases := []struct {
		name    string
		dest    string
		wantErr string
	}{
		{name: "same key", dest: src.keys(),
			wantErr: "destination key is the same as the source key"},
		{name: "occupied destination", dest: other.keys(),
			wantErr: "key already exists"},
		// Built by hand: path.Join in keyPath would drop the trailing slash.
		{name: "trailing slash", dest: mountPath + "/keys/old_keys/",
			wantErr: "destination key must be a non-empty path"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			srcBefore := dataAtPath(t, vaultCli, src.keys())
			otherBefore := dataAtPath(t, vaultCli, other.keys())

			_, err := vaultCli.Logical().Write(src.move(),
				map[string]any{"dest": tc.dest})

			require.ErrorContains(t, err, tc.wantErr)
			require.Equal(t, srcBefore, dataAtPath(t, vaultCli, src.keys()))
			require.Equal(t, otherBefore, dataAtPath(t, vaultCli, other.keys()))
		})
	}
}
