package vault_plugin_secrets_bjj_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/iden3/go-iden3-crypto/babyjub"
	"github.com/stretchr/testify/require"
)

func (p keyPath) importPath() string {
	return p.insert("import")
}

func TestImportKeys(t *testing.T) {
	vaultCli, mountPath := newVaultClient(t)

	bjjPrivHex := "e40459d3db390b67b42d31fc89c7500b54b131a9f3acf156cfa1a24272f58900"
	ethPrivHex := "052e6bb7a24a3e0eb049d5dff3125cc52285252f33022ce8d150fcf6784a5a73"
	edSeed, err := hex.DecodeString(
		"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	require.NoError(t, err)
	edPriv := ed25519.NewKeyFromSeed(edSeed)

	testCases := []struct {
		keyType    string
		privHex    string
		wantPubHex func(t *testing.T) string
	}{
		{
			keyType: "babyjubjub",
			privHex: bjjPrivHex,
			wantPubHex: func(t *testing.T) string {
				var key babyjub.PrivateKey
				raw, err := hex.DecodeString(bjjPrivHex)
				require.NoError(t, err)
				copy(key[:], raw)
				pub := key.Public().Compress()
				return hex.EncodeToString(pub[:])
			},
		},
		{
			keyType: "ethereum",
			privHex: ethPrivHex,
			wantPubHex: func(t *testing.T) string {
				key, err := crypto.HexToECDSA(ethPrivHex)
				require.NoError(t, err)
				return hex.EncodeToString(crypto.CompressPubkey(&key.PublicKey))
			},
		},
		{
			keyType: "ed25519",
			privHex: hex.EncodeToString(edPriv),
			wantPubHex: func(t *testing.T) string {
				// Derive from the seed, not from the key's last 32 bytes.
				pub := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)
				return hex.EncodeToString(pub)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.keyType, func(t *testing.T) {
			kPath := keyPath{mountPath: mountPath, keyPath: randomString()}
			_, err := vaultCli.Logical().Write(kPath.importPath(),
				map[string]any{
					"key_type":    tc.keyType,
					"private_key": tc.privHex,
					"extra_key":   "value",
				})
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := vaultCli.Logical().Delete(kPath.keys())
				if err != nil {
					t.Error(err)
				}
			})

			wantPub := tc.wantPubHex(t)
			require.Equal(t, map[string]any{
				"key_type":   tc.keyType,
				"public_key": wantPub,
				"extra_key":  "value",
			}, dataAtPath(t, vaultCli, kPath.keys()))
			require.Equal(t, map[string]any{
				"key_type":    tc.keyType,
				"public_key":  wantPub,
				"private_key": tc.privHex,
				"extra_key":   "value",
			}, dataAtPath(t, vaultCli, kPath.private()))
		})
	}
}
