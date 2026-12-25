package vault_plugin_secrets_bjj

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"path"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/helper/jsonutil"
	"github.com/hashicorp/vault/sdk/helper/locksutil"
	"github.com/hashicorp/vault/sdk/helper/wrapping"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/iden3/go-iden3-crypto/babyjub"
	"github.com/iden3/go-iden3-crypto/poseidon"
	"github.com/iden3/go-iden3-crypto/utils"
)

type backend struct {
	*framework.Backend

	// locks serialize requests that change the same storage key.
	locks locksutil.StandardLockArray
}

func (b *backend) handleMove(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {

	key := data.Get(dataKeyPath).(string)
	destKey := data.Get(dataKeyDest).(string)

	destKey = strings.TrimPrefix(destKey, "/")

	wantPrefix := path.Join(req.MountPoint, "keys") + "/"
	if !strings.HasPrefix(destKey, wantPrefix) {
		return nil, fmt.Errorf(
			"destination key path must have prefix %v", wantPrefix)
	}

	destKey = strings.TrimPrefix(destKey, wantPrefix)

	if !isCanonicalKey(destKey) {
		return logical.ErrorResponse(
			"destination key must be a non-empty path with no empty, " +
				"'.' or '..' segments"), nil
	}
	// Checked before the destination lookup: for the same key that lookup
	// finds the source's own bytes and would take the retry branch below.
	if destKey == key {
		return logical.ErrorResponse(
			"destination key is the same as the source key"), nil
	}

	defer b.lockKeys(key, destKey)()

	// Read the path
	out, err := req.Storage.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("read failed: %v", err)
	}

	// Fast-path the no data case
	if out == nil {
		return nil, nil
	}

	destOut, err := req.Storage.Get(ctx, destKey)
	if err != nil {
		return nil, fmt.Errorf("destination read failed: %v", err)
	}
	switch {
	case destOut == nil:
		err = req.Storage.Put(ctx, &logical.StorageEntry{
			Key:      destKey,
			Value:    out.Value,
			SealWrap: out.SealWrap,
		})
		if err != nil {
			return nil, fmt.Errorf("write failed: %v", err)
		}
	case bytes.Equal(destOut.Value, out.Value):
		// A previous move wrote the destination but failed to delete the
		// source; finish it instead of refusing the retry.
	default:
		return logical.ErrorResponse("key already exists"), nil
	}

	err = req.Storage.Delete(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("delete failed: %v", err)
	}

	return nil, nil
}

// lockKeys takes the write locks for keys, in lock-table order so that
// requests locking overlapping keys cannot deadlock, and returns the unlock.
func (b *backend) lockKeys(keys ...string) func() {
	locks := b.locks.LocksForKeys(keys)
	for _, l := range locks {
		l.Lock()
	}
	return func() {
		for _, l := range slices.Backward(locks) {
			l.Unlock()
		}
	}
}

// reservedMetadataField returns the first field of data that would collide
// with a field the read handlers add, skipping the request's own parameters.
func reservedMetadataField(data map[string]any,
	params ...string) (string, bool) {

	for _, name := range []string{dataKeyPrivateKey, dataKeyPublicKey,
		dataKeyType} {
		if slices.Contains(params, name) {
			continue
		}
		if _, found := data[name]; found {
			return name, true
		}
	}
	return "", false
}

// isCanonicalKey reports whether key is a relative storage key that clients
// can address as written: no empty, "." or ".." segments.
func isCanonicalKey(key string) bool {
	for segment := range strings.SplitSeq(key, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (b *backend) handleExistenceCheck(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (bool, error) {
	key := data.Get("path").(string)

	out, err := req.Storage.Get(ctx, key)
	if err != nil {
		return false, fmt.Errorf("existence check failed: %v", err)
	}

	return out != nil, nil
}

func (b *backend) handleNewRandomKey(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {

	keyPath := data.Get(dataKeyPath).(string)
	if keyPath == "" {
		return nil, errors.New("key path is empty")
	}

	if name, found := reservedMetadataField(req.Data, dataKeyType); found {
		return logical.ErrorResponse(
			fmt.Sprintf("%q is reserved and cannot be used as metadata", name)), nil
	}

	defer b.lockKeys(keyPath)()

	// Read the path
	out, err := req.Storage.Get(ctx, keyPath)
	if err != nil {
		return nil, fmt.Errorf("read failed: %v", err)
	}
	if out != nil {
		return logical.ErrorResponse("key already exists"), nil
	}

	keyTp, err := newKeyTypeFromString(data.Get(dataKeyType).(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	var privKey string
	switch keyTp {
	case keyTypeBJJ:
		privKey = randomBjjKey()
	case keyTypeEthereum:
		privKey, err = randomEthereumKey()
	case keyTypeEd25519:
		privKey, err = randomEd25519Key()
	default:
		return logical.ErrorResponse("unsupported key type"), nil
	}
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	extra := make(map[string]interface{})
	var obj = map[string]interface{}{
		privKeyMaterial: privKey,
		privKeyType:     keyTp.String(),
		extraData:       extra,
	}

	for k, v := range req.Data {
		if k == dataKeyType {
			continue
		}
		extra[k] = v
	}

	entry, err := logical.StorageEntryJSON(keyPath, obj)
	if err != nil {
		return nil, fmt.Errorf("json encoding failed: %v", err)
	}

	err = req.Storage.Put(ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("failed to write: %v", err)
	}

	return nil, nil
}

func (b *backend) handleImport(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {

	keyPath := data.Get(dataKeyPath).(string)
	if keyPath == "" {
		return nil, errors.New("key path is empty")
	}

	if name, found := reservedMetadataField(req.Data, dataKeyType, dataKeyPrivateKey); found {
		return logical.ErrorResponse(
			fmt.Sprintf("%q is reserved and cannot be used as metadata", name)), nil
	}

	defer b.lockKeys(keyPath)()

	// Read the path
	out, err := req.Storage.Get(ctx, keyPath)
	if err != nil {
		return nil, fmt.Errorf("read failed: %v", err)
	}
	if out != nil {
		return logical.ErrorResponse("key already exists"), nil
	}

	keyTp, err := newKeyTypeFromString(data.Get(dataKeyType).(string))
	if err != nil {
		return logical.ErrorResponse(err.Error()), nil
	}

	keyMaterial, ok := data.Get(dataKeyPrivateKey).(string)
	if !ok {
		return nil, errors.New("private key is not found")
	}

	var privKey string
	switch keyTp {
	case keyTypeBJJ:
		privKey, err = normalizeBjjKey(keyMaterial)
	case keyTypeEthereum:
		privKey, err = normalizeEthereumKey(keyMaterial)
	case keyTypeEd25519:
		privKey, err = normalizeEd25519Key(keyMaterial)
	default:
		return logical.ErrorResponse("unsupported key type"), nil
	}
	if err != nil {
		return logical.ErrorResponse(
			fmt.Sprintf("key check failed: %v", err.Error())), nil
	}

	extra := make(map[string]interface{})
	for k, v := range req.Data {
		if k == dataKeyType || k == dataKeyPrivateKey {
			continue
		}
		extra[k] = v
	}

	var obj = map[string]interface{}{
		privKeyMaterial: privKey,
		privKeyType:     keyTp.String(),
		extraData:       extra,
	}

	entry, err := logical.StorageEntryJSON(keyPath, obj)
	if err != nil {
		return nil, fmt.Errorf("json encoding failed: %v", err)
	}

	err = req.Storage.Put(ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("failed to write: %v", err)
	}

	return nil, nil
}

func (b *backend) handleSign(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {

	key := data.Get(dataKeyPath).(string)
	dataToSign := data.Get(dataKeyData).(string)

	// Read the path
	out, err := req.Storage.Get(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("read failed: %v", err)
	}

	// Fast-path the no data case
	if out == nil {
		return nil, nil
	}

	// Decode the data
	var rawData map[string]interface{}

	if err := jsonutil.DecodeJSON(out.Value, &rawData); err != nil {
		return nil, fmt.Errorf("json decoding failed: %v", err)
	}

	pkStr, keyTp, err := extractKeyAndType(rawData)
	if err != nil {
		return nil, err
	}

	var signature string
	switch keyTp {
	case keyTypeBJJ:
		signature, err = signWithBJJ(pkStr, dataToSign)
	case keyTypeEthereum:
		signature, err = signWithETH(pkStr, dataToSign)
	case keyTypeEd25519:
		signature, err = signWithEd25519(pkStr, dataToSign)
	default:
		return logical.ErrorResponse("unsupported key type"), nil
	}
	if err != nil {
		return nil, err
	}

	resp := &logical.Response{
		Data: map[string]interface{}{
			dataKeySignature: signature,
			dataKeyData:      dataToSign,
		},
	}

	return resp, nil
}

func (b *backend) getReadHandler(showPrivate bool) framework.OperationFunc {
	return func(ctx context.Context, req *logical.Request,
		data *framework.FieldData) (*logical.Response, error) {

		key := data.Get("path").(string)

		// Read the path
		out, err := req.Storage.Get(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("read failed: %v", err)
		}

		// Fast-path the no data case
		if out == nil {
			return nil, nil
		}

		// Decode the data
		var rawData map[string]interface{}

		if err := jsonutil.DecodeJSON(out.Value, &rawData); err != nil {
			return nil, fmt.Errorf("json decoding failed: %v", err)
		}

		privKeyStr, keyTp, err := extractKeyAndType(rawData)
		if err != nil {
			return nil, fmt.Errorf("unable to extract key and type: %v", err)
		}

		outData, ok := rawData[extraData].(map[string]interface{})
		if !ok {
			outData = make(map[string]interface{})
		}
		// Entries from earlier releases may hold private_key as metadata.
		if !showPrivate {
			delete(outData, dataKeyPrivateKey)
		}

		switch keyTp {
		case keyTypeBJJ:
			outData[dataKeyPublicKey], err = bjjPubKeyFromHex(privKeyStr)
		case keyTypeEthereum:
			outData[dataKeyPublicKey], err = ethPubKeyFromHex(privKeyStr)
		case keyTypeEd25519:
			outData[dataKeyPublicKey], err = ed25519PubKeyFromHex(privKeyStr)
		default:
			return logical.ErrorResponse("unsupported key type"), nil
		}
		if err != nil {
			return nil, err
		}

		outData[privKeyType] = keyTp.String()

		if showPrivate {
			outData[dataKeyPrivateKey] = rawData[privKeyMaterial]
		}

		resp := &logical.Response{Data: outData}

		// Ensure seal wrapping is carried through if the response is
		// response-wrapped
		if out.SealWrap {
			if resp.WrapInfo == nil {
				resp.WrapInfo = &wrapping.ResponseWrapInfo{}
			}
			resp.WrapInfo.SealWrap = out.SealWrap
		}

		return resp, nil
	}
}

func (b *backend) handleWrite(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {
	key := data.Get("path").(string)
	if key == "" {
		return logical.ErrorResponse("missing path"), nil
	}

	if name, found := reservedMetadataField(req.Data); found {
		return logical.ErrorResponse(
			fmt.Sprintf("%q is reserved and cannot be used as metadata", name)), nil
	}

	defer b.lockKeys(key)()

	out, err := req.Storage.Get(ctx, key)
	if err != nil {
		return nil, err
	}

	if out == nil {
		return logical.ErrorResponse("key not found"), nil
	}

	var rawData map[string]interface{}

	if err := jsonutil.DecodeJSON(out.Value, &rawData); err != nil {
		return nil, fmt.Errorf("json decoding failed: %v", err)
	}

	// Check that some fields are given
	if len(req.Data) == 0 {
		delete(rawData, extraData)
		return logical.ErrorResponse("missing data fields"), nil
	} else {
		rawData[extraData] = req.Data
	}

	entry, err := logical.StorageEntryJSON(key, rawData)
	if err != nil {
		return nil, err
	}

	if err := req.Storage.Put(ctx, entry); err != nil {
		return nil, fmt.Errorf("failed to write: %v", err)
	}

	return nil, nil
}

func (b *backend) handleDelete(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {

	key := data.Get("path").(string)

	// Delete the key at the request path
	defer b.lockKeys(key)()

	if err := req.Storage.Delete(ctx, key); err != nil {
		return nil, err
	}

	return nil, nil
}

func (b *backend) handleList(ctx context.Context, req *logical.Request,
	data *framework.FieldData) (*logical.Response, error) {

	// Right now we only handle directories, so ensure it ends with /; however,
	// some physical backends may not handle the "/" case properly, so only add
	// it if we're not listing the root
	path := data.Get("path").(string)
	if path != "" && !strings.HasSuffix(path, "/") {
		path = path + "/"
	}

	// List the keys at the prefix given by the request
	keys, err := req.Storage.List(ctx, path)
	if err != nil {
		return nil, err
	}

	// Generate the response
	return logical.ListResponse(keys), nil
}

func decodeBJJDigestData(digestHex string) (*big.Int, error) {
	digestBytes, err := hex.DecodeString(digestHex)
	if err != nil {
		return nil, fmt.Errorf("unable to decode digest from hex: %v", err)
	}
	i := new(big.Int).SetBytes(utils.SwapEndianness(digestBytes))
	if !utils.CheckBigIntInField(i) {
		return nil, errors.New("digest data is not inside Finite Field")
	}
	return new(big.Int).SetBytes(utils.SwapEndianness(digestBytes)), nil
}

type keyType uint8

func (t keyType) String() string {
	switch t {
	case keyTypeBJJ:
		return keyTypeBJJStr
	case keyTypeEthereum:
		return keyTypeEthereumStr
	case keyTypeEd25519:
		return keyTypeEd25519Str
	default:
		return "unknown"
	}
}

const (
	keyTypeUnknown keyType = iota
	keyTypeBJJ
	keyTypeEthereum
	keyTypeEd25519
)

const (
	keyTypeBJJStr      = "babyjubjub"
	keyTypeEthereumStr = "ethereum"
	keyTypeEd25519Str  = "ed25519"
)

func newKeyTypeFromString(tp string) (keyType, error) {
	switch tp {
	case keyTypeBJJStr:
		return keyTypeBJJ, nil
	case keyTypeEthereumStr:
		return keyTypeEthereum, nil
	case keyTypeEd25519Str:
		return keyTypeEd25519, nil
	default:
		return keyTypeUnknown, errors.New("unknown key type")
	}
}

// hex representation of random BJJ key
func randomBjjKey() string {
	privKey := babyjub.NewRandPrivKey()
	return hex.EncodeToString(privKey[:])
}

// hex representation of random Ethereum key
func randomEthereumKey() (string, error) {
	key, err := crypto.GenerateKey()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(crypto.FromECDSA(key)), nil
}

// hex representation of the random Ed25519 key
func randomEd25519Key() (string, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(key), nil
}

func decodeBjjPrivKey(keyStr string) (babyjub.PrivateKey, error) {
	var key babyjub.PrivateKey
	privKeyBytes, err := hex.DecodeString(keyStr)
	if err != nil {
		return key, err
	}

	if len(privKeyBytes) != len(key) {
		return key, errors.New("private key data length is incorrect")
	}

	copy(key[:], privKeyBytes)
	return key, nil
}

func decodeEthPrivKey(keyStr string) (*ecdsa.PrivateKey, error) {
	return crypto.HexToECDSA(keyStr)
}

func decodeEd25519PrivKey(keyStr string) (ed25519.PrivateKey, error) {
	data, err := hex.DecodeString(keyStr)
	if err != nil {
		return nil, fmt.Errorf("unable to decode ed25519 private key: %w", err)
	}
	if len(data) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key size: %d", len(data))
	}
	return data, nil
}

func bjjPubKeyFromHex(keyStr string) (string, error) {
	key, err := decodeBjjPrivKey(keyStr)
	if err != nil {
		return "", err
	}
	pubKeyComp := key.Public().Compress()
	return hex.EncodeToString(pubKeyComp[:]), nil
}

func ethPubKeyFromHex(keyStr string) (string, error) {
	key, err := decodeEthPrivKey(keyStr)
	if err != nil {
		return "", err
	}

	pubKey, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		return "", errors.New("unable to convert private key to public key")
	}

	return hex.EncodeToString(crypto.CompressPubkey(pubKey)), nil
}

func ed25519PubKeyFromHex(keyStr string) (string, error) {
	key, err := decodeEd25519PrivKey(keyStr)
	if err != nil {
		return "", err
	}

	pubKey, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return "", errors.New("unable to convert private key to public key")
	}

	return hex.EncodeToString(pubKey), nil
}

func extractKeyAndType(data map[string]interface{}) (string, keyType, error) {
	pkStr, ok := data[privKeyMaterial].(string)
	if !ok {
		return "", keyTypeUnknown, fmt.Errorf("key material not found")
	}

	keyTpStr, ok := data[privKeyType].(string)
	if !ok {
		return "", keyTypeUnknown, fmt.Errorf("key type not found")
	}

	keyTp, err := newKeyTypeFromString(keyTpStr)
	if err != nil {
		return "", keyTypeUnknown, fmt.Errorf("invalid key type: %v", err)
	}

	return pkStr, keyTp, nil
}

func signWithBJJ(privKey string, dataToSign string) (string, error) {
	pKey, err := decodeBjjPrivKey(privKey)
	if err != nil {
		return "", err
	}

	digest, err := decodeBJJDigestData(dataToSign)
	if err != nil {
		return "", err
	}

	// If this function returns error, SignPoseidon would panic. So handle
	// this error here.
	_, err = poseidon.Hash([]*big.Int{digest})
	if err != nil {
		return "", fmt.Errorf("unable to sign with BJJ, hash error: %v", err)
	}
	sig := pKey.SignPoseidon(digest)
	sigComp := sig.Compress()
	return hex.EncodeToString(sigComp[:]), nil
}

func signWithETH(privKeyHex string, dataToSign string) (string, error) {
	privKey, err := decodeEthPrivKey(privKeyHex)
	if err != nil {
		return "", err
	}

	digest, err := hex.DecodeString(dataToSign)
	if err != nil {
		return "", fmt.Errorf(
			"unable to decode data to sign from hex string to bytes: %v", err)
	}
	sig, err := crypto.Sign(digest, privKey)
	if err != nil {
		return "", fmt.Errorf("unable to sign data with ethereum key: %v", err)
	}
	return hex.EncodeToString(sig), err
}

func signWithEd25519(privKeyHex string, dataToSign string) (string, error) {
	privKey, err := decodeEd25519PrivKey(privKeyHex)
	if err != nil {
		return "", err
	}

	data, err := hex.DecodeString(dataToSign)
	if err != nil {
		return "", fmt.Errorf(
			"unable to decode data to sign from hex string to bytes: %v", err)
	}
	return hex.EncodeToString(ed25519.Sign(privKey, data)), nil
}

// take key hex string, try to convert it to BJJ private key, check for errors
// and convert to hex string back
func normalizeBjjKey(keyHex string) (string, error) {
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("unable to decode BJJ key from hex: %v", err)
	}
	if len(keyBytes) != len(babyjub.PrivateKey{}) {
		return "", fmt.Errorf("BJJ key data length is incorrect")
	}
	return hex.EncodeToString(keyBytes), nil
}

// take key hex string, try to convert it to Ethereum private key, check for
// errors and convert to hex string back
func normalizeEthereumKey(keyHex string) (string, error) {
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("unable to decode Ethereum key from hex: %v", err)
	}
	key, err := crypto.ToECDSA(keyBytes)
	if err != nil {
		return "",
			fmt.Errorf("unable to convert Ethereum key to ECDSA: %v", err)
	}
	keyBytes = crypto.FromECDSA(key)
	return hex.EncodeToString(keyBytes), nil
}

// take key hex string, try to convert it to Ed25519 private key, check for
// errors and convert to hex string back
func normalizeEd25519Key(keyHex string) (string, error) {
	key, err := decodeEd25519PrivKey(keyHex)
	if err != nil {
		return "", err
	}
	// The last 32 bytes are the public key; Public() returns them as stored,
	// so a mismatch would be reported as the key's public key.
	if !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
		return "", errors.New(
			"ed25519 public key half does not match the private key seed")
	}
	return hex.EncodeToString(key), nil
}
