package vault_plugin_secrets_bjj

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/helper/locksutil"
	"github.com/hashicorp/vault/sdk/logical"
)

const (
	dataKeyPath       = "path"
	dataKeyDest       = "dest"
	dataKeyData       = "data"
	dataKeyPublicKey  = "public_key"
	dataKeyPrivateKey = "private_key"
	dataKeyType       = "key_type"
	dataKeySignature  = "signature"
)

const (
	privKeyMaterial = "key_material"
	privKeyType     = "key_type"
	extraData       = "extra"
)

func Factory(ctx context.Context,
	conf *logical.BackendConfig) (logical.Backend, error) {

	supportedTypes := strings.Join([]string{keyTypeBJJStr,
		keyTypeEthereumStr, keyTypeEd25519Str}, ", ")

	b := &backend{locks: locksutil.CreateLocks()}

	backend := &framework.Backend{
		BackendType: logical.TypeLogical,
		Help:        strings.TrimSpace(backendHelp),

		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{
				"*",
			},
		},

		Paths: []*framework.Path{
			{
				Pattern: `sign/(?P<path>.*)`,

				Fields: map[string]*framework.FieldSchema{
					dataKeyPath: {
						Type:        framework.TypeString,
						Description: "Location of the secret.",
					},
					dataKeyData: {
						Type: framework.TypeString,
						Description: "Data to sign. For BJJ data should be " +
							"hex representation of little endian encoded int." +
							" For ethereum key it should be hex encoded " +
							"32-bytes hash. For Ed25519 data is a hex " +
							"encoded arbitrary byte array.",
						Required: true,
					},
				},

				Operations: map[logical.Operation]framework.OperationHandler{
					logical.ReadOperation: &framework.PathOperation{
						Callback: b.handleSign,
					},
				},

				ExistenceCheck: b.handleExistenceCheck,

				HelpSynopsis:    "Sign payload with a private key",
				HelpDescription: "",
			},
			{
				Pattern: `move/(?P<path>.*)`,
				Fields: map[string]*framework.FieldSchema{
					dataKeyPath: {
						Type:        framework.TypeString,
						Description: "Location of the secret.",
					},
					dataKeyDest: {
						Type:        framework.TypeString,
						Description: "New location of the secret.",
					},
				},
				Operations: map[logical.Operation]framework.OperationHandler{
					logical.CreateOperation: &framework.PathOperation{
						Callback: b.handleMove,
					},
					logical.UpdateOperation: &framework.PathOperation{
						Callback: b.handleMove,
					},
				},
				ExistenceCheck:  b.handleExistenceCheck,
				HelpSynopsis:    "Move to other path",
				HelpDescription: "",
			},
			{
				Pattern: `new/(?P<path>.*)`,

				Fields: map[string]*framework.FieldSchema{
					dataKeyPath: {
						Type:        framework.TypeString,
						Description: "Location of the secret.",
					},
					dataKeyType: {
						Type: framework.TypeString,
						Description: "Key type. Supported types: " +
							supportedTypes,
						Required: true,
						AllowedValues: []interface{}{keyTypeBJJStr,
							keyTypeEthereumStr, keyTypeEd25519Str},
					},
				},

				Operations: map[logical.Operation]framework.OperationHandler{
					logical.CreateOperation: &framework.PathOperation{
						Callback: b.handleNewRandomKey,
					},
					logical.UpdateOperation: &framework.PathOperation{
						Callback: b.handleNewRandomKey,
					},
				},

				ExistenceCheck: b.handleExistenceCheck,

				HelpSynopsis:    "Create a new random key",
				HelpDescription: "",
			},
			{
				Pattern: `import/(?P<path>.*)`,

				Fields: map[string]*framework.FieldSchema{
					dataKeyPath: {
						Type:        framework.TypeString,
						Description: "Location of the key.",
					},
					dataKeyType: {
						Type: framework.TypeString,
						Description: "Key type. Supported types: " +
							supportedTypes,
						Required: true,
						AllowedValues: []interface{}{keyTypeBJJStr,
							keyTypeEthereumStr, keyTypeEd25519Str},
					},
					dataKeyPrivateKey: {
						Type:        framework.TypeString,
						Description: "Hex encoded private key material.",
						Required:    true,
					},
				},

				Operations: map[logical.Operation]framework.OperationHandler{
					logical.CreateOperation: &framework.PathOperation{
						Callback: b.handleImport,
					},
					logical.UpdateOperation: &framework.PathOperation{
						Callback: b.handleImport,
					},
				},

				ExistenceCheck: b.handleExistenceCheck,

				HelpSynopsis:    "Import private key",
				HelpDescription: "",
			},
			{
				Pattern: `keys/(?P<path>.*)`,

				Fields: map[string]*framework.FieldSchema{
					"path": {
						Type:        framework.TypeString,
						Description: "Location of the secret.",
					},
				},

				Operations: map[logical.Operation]framework.OperationHandler{
					logical.ReadOperation: &framework.PathOperation{
						Callback: b.getReadHandler(false),
					},
					logical.CreateOperation: &framework.PathOperation{
						Callback: b.handleWrite,
					},
					logical.UpdateOperation: &framework.PathOperation{
						Callback: b.handleWrite,
					},
					logical.DeleteOperation: &framework.PathOperation{
						Callback: b.handleDelete,
					},
					logical.ListOperation: &framework.PathOperation{
						Callback: b.handleList,
					},
				},

				ExistenceCheck: b.handleExistenceCheck,

				HelpSynopsis:    strings.TrimSpace(backendHelpSynopsis),
				HelpDescription: strings.TrimSpace(backendHelpDescription),
			},
			{
				Pattern: `private/(?P<path>.*)`,

				Fields: map[string]*framework.FieldSchema{
					"path": {
						Type:        framework.TypeString,
						Description: "Location of the key.",
					},
				},

				Operations: map[logical.Operation]framework.OperationHandler{
					logical.ReadOperation: &framework.PathOperation{
						Callback: b.getReadHandler(true),
					},
				},

				ExistenceCheck: b.handleExistenceCheck,

				HelpSynopsis:    strings.TrimSpace(backendHelpSynopsis),
				HelpDescription: strings.TrimSpace(backendHelpDescription),
			},
		},
		Secrets: []*framework.Secret{
			{
				Type:  "kv",
				Renew: b.getReadHandler(false),
				Revoke: func(ctx context.Context, req *logical.Request,
					data *framework.FieldData) (*logical.Response, error) {
					// This is a no-op
					return nil, nil
				},
			},
		},
	}

	if conf == nil {
		return nil, fmt.Errorf("Configuation passed into backend is nil")
	}
	_ = backend.Setup(ctx, conf)
	b.Backend = backend

	return b, nil
}

const backendHelp = `
The backend handles operations on BabyJubJub, Ethereum & Ed25519 keys.
Vault encrypts every entry the backend stores, so keys are never written
to the storage backend unencrypted. The plugin itself handles the
plaintext private keys while it generates, imports, signs with and
returns them.
`

const backendHelpSynopsis = `
The IDEN3 backend generate or import private keys for BabyJubJub, Ethereum or 
Ed25519. Allowing you to sign messages with these keys.
`

const backendHelpDescription = `
The IDEN3 backend generate or import private keys for BabyJubJub, Ethereum or
Ed25519.
`
