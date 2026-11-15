/***************************************************************
 *
 * Copyright (C) 2026, Pelican Project, Morgridge Institute for Research
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you
 * may not use this file except in compliance with the License.  You may
 * obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ***************************************************************/

package local_cache

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sync"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/pkg/errors"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/hkdf"

	"github.com/pelicanplatform/pelican/config"
	"github.com/pelicanplatform/pelican/utils"
)

const (
	masterKeyFileName = "masterkey.json"
)

// EncryptionManager handles all encryption operations for the cache.
//
// The masterKey is loaded (or generated) once during construction and is
// never mutated afterwards.  Two child keys are derived from it via HKDF
// so that nothing ever uses the masterKey directly:
//
//   - dekWrapKey  – wraps/unwraps per-object data encryption keys (DEKs)
//   - the DB key  – returned by DeriveDBKey for BadgerDB encryption
//
// The mu mutex protects only the on-disk serialization in saveMasterKey
// (called by UpdateMasterKeyEncryption); reader methods are lock-free
// because the fields they touch are immutable after construction.
type EncryptionManager struct {
	masterKey  []byte
	dekWrapKey []byte // HKDF-derived key used to wrap per-object DEKs
	baseDir    string
	mu         sync.Mutex // protects saveMasterKey only
}

// NewEncryptionManager creates a new encryption manager
// It loads or creates the master key from the specified directory.
//
// Requires issuer keys to be initialized via config.GetIssuerPublicJWKS() or
// InitIssuerKeyForTests() before calling this function.
func NewEncryptionManager(baseDir string) (*EncryptionManager, error) {
	em := &EncryptionManager{
		baseDir: baseDir,
	}

	// Try to load existing master key or create new one
	if err := em.loadOrCreateMasterKey(); err != nil {
		return nil, errors.Wrap(err, "failed to initialize encryption manager")
	}
	if err := em.deriveWrapKey(); err != nil {
		return nil, err
	}
	return em, nil
}

// loadEncryptionManager is NewEncryptionManager for a directory that must
// already have a master key: it fails if there is none, or none that the issuer
// keys can decrypt, where NewEncryptionManager replaces it.  Everything written
// under a replaced key is lost.
func loadEncryptionManager(baseDir string) (*EncryptionManager, error) {
	em := &EncryptionManager{baseDir: baseDir}
	data, err := os.ReadFile(filepath.Join(baseDir, masterKeyFileName))
	if err != nil {
		return nil, errors.Wrap(err, "failed to read the master key")
	}
	if em.masterKey, err = em.decryptMasterKey(data); err != nil {
		return nil, errors.Wrap(err, "failed to decrypt the master key with this server's issuer keys")
	}
	if err := em.deriveWrapKey(); err != nil {
		return nil, err
	}
	return em, nil
}

// deriveWrapKey derives the DEK-wrapping key, so that nothing uses masterKey
// directly.
func (em *EncryptionManager) deriveWrapKey() error {
	hkdfReader := hkdf.New(sha256.New, em.masterKey, nil, []byte("pelican-cache-dek-wrapping"))
	em.dekWrapKey = make([]byte, KeySize)
	if _, err := io.ReadFull(hkdfReader, em.dekWrapKey); err != nil {
		return errors.Wrap(err, "failed to derive DEK wrapping key")
	}
	return nil
}

// loadOrCreateMasterKey loads the master key from disk or creates a new one
func (em *EncryptionManager) loadOrCreateMasterKey() error {
	keyPath := filepath.Join(em.baseDir, masterKeyFileName)

	// Check if master key file exists
	if data, err := os.ReadFile(keyPath); err == nil {
		// Try to load existing key
		key, err := em.decryptMasterKey(data)
		if err == nil {
			em.masterKey = key
			log.Debug("Loaded existing master key from disk")
			return nil
		}
		log.Warnf("Failed to decrypt existing master key: %v, will create new one", err)
	}

	// Create new master key
	em.masterKey = make([]byte, KeySize)
	if _, err := rand.Read(em.masterKey); err != nil {
		return errors.Wrap(err, "failed to generate master key")
	}

	// Save encrypted master key
	if err := em.saveMasterKey(); err != nil {
		return errors.Wrap(err, "failed to save master key")
	}

	log.Debug("Created and saved new master key")
	return nil
}

// decryptMasterKey decrypts the master key using available issuer private keys
func (em *EncryptionManager) decryptMasterKey(data []byte) ([]byte, error) {
	var keyFile MasterKeyFile
	if err := json.Unmarshal(data, &keyFile); err != nil {
		return nil, errors.Wrap(err, "failed to parse master key file")
	}

	issuerKeys := config.GetIssuerPrivateKeys()
	if len(issuerKeys) == 0 {
		return nil, errors.New("no issuer private keys available")
	}

	// Try each issuer key to decrypt
	for kid, privKey := range issuerKeys {
		encryptedKey, exists := keyFile.Keys[kid]
		if !exists {
			continue
		}

		decrypted, err := decryptWithJWK(privKey, encryptedKey)
		if err != nil {
			log.Debugf("Failed to decrypt master key with key %s: %v", kid, err)
			continue
		}

		return decrypted, nil
	}

	return nil, errMasterKeyUnwrappable
}

// errMasterKeyUnwrappable says that issuer keys are loaded but none of them
// wrapped the master key -- every key that did has been rotated out.
var errMasterKeyUnwrappable = errors.New("no issuer key could decrypt the master key")

// masterKeyUnwrappable reports whether baseDir holds a master key that none
// of the loaded issuer keys can unwrap.  It is false when there is no master
// key, or no issuer key to try, or the key file cannot be read.
func masterKeyUnwrappable(baseDir string) bool {
	data, err := os.ReadFile(filepath.Join(baseDir, masterKeyFileName))
	if err != nil {
		return false
	}
	_, err = (&EncryptionManager{baseDir: baseDir}).decryptMasterKey(data)
	return errors.Is(err, errMasterKeyUnwrappable)
}

// saveMasterKey encrypts and saves the master key to disk
func (em *EncryptionManager) saveMasterKey() error {
	issuerKeys := config.GetIssuerPrivateKeys()
	if len(issuerKeys) == 0 {
		return errors.New("no issuer private keys available to encrypt master key")
	}

	keyFile := MasterKeyFile{
		Keys: make(map[string][]byte),
	}

	// Encrypt master key with each issuer key
	for kid, privKey := range issuerKeys {
		encrypted, err := encryptWithJWK(privKey, em.masterKey)
		if err != nil {
			log.Warnf("Failed to encrypt master key with key %s: %v", kid, err)
			continue
		}
		keyFile.Keys[kid] = encrypted
	}

	if len(keyFile.Keys) == 0 {
		return errors.New("failed to encrypt master key with any issuer key")
	}

	// Marshal to JSON
	data, err := json.MarshalIndent(keyFile, "", "  ")
	if err != nil {
		return errors.Wrap(err, "failed to marshal master key file")
	}

	keyPath := filepath.Join(em.baseDir, masterKeyFileName)
	if err := utils.WriteFileAtomic(keyPath, data, 0600); err != nil {
		return errors.Wrap(err, "failed to write master key file")
	}

	return nil
}

// UpdateMasterKeyEncryption re-encrypts the master key with current issuer keys
// This should be called when issuer keys change
func (em *EncryptionManager) UpdateMasterKeyEncryption() error {
	em.mu.Lock()
	defer em.mu.Unlock()

	return em.saveMasterKey()
}

// DeriveDBKey derives a separate encryption key for BadgerDB using HKDF.
// This ensures proper key separation: the DEK-wrapping key handles
// per-object keys, while this derived key encrypts BadgerDB's LSM tree
// and WAL files (protecting metadata such as ETags, URLs, and
// timestamps at rest).
//
// masterKey is immutable after construction, so no lock is needed.
func (em *EncryptionManager) DeriveDBKey() ([]byte, error) {
	hkdfReader := hkdf.New(sha256.New, em.masterKey, nil, []byte("pelican-cache-badgerdb-encryption"))
	dbKey := make([]byte, KeySize)
	if _, err := io.ReadFull(hkdfReader, dbKey); err != nil {
		return nil, errors.Wrap(err, "failed to derive BadgerDB encryption key")
	}
	return dbKey, nil
}

// GenerateDataKey generates a new random data encryption key (DEK)
func (em *EncryptionManager) GenerateDataKey() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, errors.Wrap(err, "failed to generate data key")
	}
	return key, nil
}

// zeroNonce returns a fresh zero nonce for AES-GCM.
// Callers no longer need to generate or persist a nonce because each
// instance already has a unique random DEK.  For block encryption
// blockNonce XORs the block number into the last 4 bytes; for inline
// objects there is exactly one encryption per DEK, so a zero nonce
// is safe.
func zeroNonce() []byte {
	return make([]byte, NonceSize)
}

// EncryptDataKey encrypts a DEK using the HKDF-derived wrapping key.
// The wrapping key is immutable after construction, so no lock is needed.
func (em *EncryptionManager) EncryptDataKey(dek []byte) ([]byte, error) {
	block, err := aes.NewCipher(em.dekWrapKey)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.Wrap(err, "failed to generate nonce")
	}

	// Prepend nonce to ciphertext
	ciphertext := gcm.Seal(nonce, nonce, dek, nil)
	return ciphertext, nil
}

// DecryptDataKey decrypts a DEK using the HKDF-derived wrapping key.
// The wrapping key is immutable after construction, so no lock is needed.
func (em *EncryptionManager) DecryptDataKey(encryptedDEK []byte) ([]byte, error) {
	block, err := aes.NewCipher(em.dekWrapKey)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	nonceSize := gcm.NonceSize()
	if len(encryptedDEK) < nonceSize {
		return nil, errors.New("encrypted DEK too short")
	}

	nonce, ciphertext := encryptedDEK[:nonceSize], encryptedDEK[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// BlockEncryptor handles encryption/decryption of individual blocks
type BlockEncryptor struct {
	gcm       cipher.AEAD
	baseNonce []byte
}

// NewBlockEncryptor creates a new block encryptor with the given DEK and base nonce
func NewBlockEncryptor(dek, baseNonce []byte) (*BlockEncryptor, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	if len(baseNonce) != NonceSize {
		return nil, errors.Errorf("invalid nonce size: got %d, want %d", len(baseNonce), NonceSize)
	}

	return &BlockEncryptor{
		gcm:       gcm,
		baseNonce: baseNonce,
	}, nil
}

// blockNonce derives a unique nonce for a specific block by XOR-ing
// the block number into the base nonce.  The result is written into
// the caller-provided array so the nonce lives on the stack and no
// heap allocation is needed.
func (be *BlockEncryptor) blockNonce(nonce *[NonceSize]byte, blockNum uint32) {
	copy(nonce[:], be.baseNonce)

	// XOR block number into the last 4 bytes of the nonce
	nonce[NonceSize-4] ^= byte(blockNum >> 24)
	nonce[NonceSize-3] ^= byte(blockNum >> 16)
	nonce[NonceSize-2] ^= byte(blockNum >> 8)
	nonce[NonceSize-1] ^= byte(blockNum)
}

// EncryptBlock encrypts a block of data and returns data + auth tag
// The input data must be exactly BlockDataSize bytes (or less for the last block)
// The output is BlockTotalSize bytes (data + 16 byte auth tag)
func (be *BlockEncryptor) EncryptBlock(blockNum uint32, data []byte) ([]byte, error) {
	if len(data) > BlockDataSize {
		return nil, errors.Errorf("block data too large: %d > %d", len(data), BlockDataSize)
	}

	var nonce [NonceSize]byte
	be.blockNonce(&nonce, blockNum)

	// Encrypt and append auth tag
	// The result is ciphertext || tag
	return be.gcm.Seal(nil, nonce[:], data, nil), nil
}

// EncryptBlockTo encrypts a block of data directly into the provided destination buffer.
// dst must have sufficient capacity (at least len(data) + AuthTagSize).
// The encrypted data is appended to dst and the resulting slice is returned.
// This avoids allocation when dst has enough capacity.
func (be *BlockEncryptor) EncryptBlockTo(dst []byte, blockNum uint32, data []byte) ([]byte, error) {
	if len(data) > BlockDataSize {
		return nil, errors.Errorf("block data too large: %d > %d", len(data), BlockDataSize)
	}

	var nonce [NonceSize]byte
	be.blockNonce(&nonce, blockNum)

	// Encrypt and append auth tag directly into dst
	return be.gcm.Seal(dst, nonce[:], data, nil), nil
}

// DecryptBlock decrypts a block and verifies its authentication tag
// Input is BlockTotalSize bytes (ciphertext + auth tag)
// Returns the decrypted data (up to BlockDataSize bytes)
func (be *BlockEncryptor) DecryptBlock(blockNum uint32, encryptedBlock []byte) ([]byte, error) {
	var nonce [NonceSize]byte
	be.blockNonce(&nonce, blockNum)

	return be.gcm.Open(nil, nonce[:], encryptedBlock, nil)
}

// DecryptBlockTo decrypts a block directly into the provided destination buffer.
// dst must have sufficient capacity (at least len(encryptedBlock) - AuthTagSize).
// The decrypted data is appended to dst and the resulting slice is returned.
// This avoids allocation when dst has enough capacity.
func (be *BlockEncryptor) DecryptBlockTo(dst []byte, blockNum uint32, encryptedBlock []byte) ([]byte, error) {
	var nonce [NonceSize]byte
	be.blockNonce(&nonce, blockNum)

	return be.gcm.Open(dst, nonce[:], encryptedBlock, nil)
}

// EncryptInline encrypts data for inline storage (small objects)
func (em *EncryptionManager) EncryptInline(data, dek, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	return gcm.Seal(nil, nonce, data, nil), nil
}

// DecryptInline decrypts inline data (small objects)
func (em *EncryptionManager) DecryptInline(encryptedData, dek, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	return gcm.Open(nil, nonce, encryptedData, nil)
}

// encryptWithJWK encrypts data using a JWK private key (using its public key)
func encryptWithJWK(key jwk.Key, data []byte) ([]byte, error) {
	var rawKey any
	if err := key.Raw(&rawKey); err != nil {
		return nil, errors.Wrap(err, "failed to get raw key")
	}

	switch k := rawKey.(type) {
	case *ecdsa.PrivateKey:
		return encryptWithECDSA(&k.PublicKey, data)
	case *rsa.PrivateKey:
		return encryptWithRSA(&k.PublicKey, data)
	default:
		return nil, errors.Errorf("unsupported key type: %T", rawKey)
	}
}

// decryptWithJWK decrypts data using a JWK private key
func decryptWithJWK(key jwk.Key, data []byte) ([]byte, error) {
	var rawKey any
	if err := key.Raw(&rawKey); err != nil {
		return nil, errors.Wrap(err, "failed to get raw key")
	}

	switch k := rawKey.(type) {
	case *ecdsa.PrivateKey:
		return decryptWithECDSA(k, data)
	case *rsa.PrivateKey:
		return decryptWithRSA(k, data)
	default:
		return nil, errors.Errorf("unsupported key type: %T", rawKey)
	}
}

// encryptWithRSA encrypts data using RSA-OAEP
func encryptWithRSA(pubKey *rsa.PublicKey, data []byte) ([]byte, error) {
	hash := sha256.New()
	return rsa.EncryptOAEP(hash, rand.Reader, pubKey, data, nil)
}

// decryptWithRSA decrypts data using RSA-OAEP
func decryptWithRSA(privKey *rsa.PrivateKey, data []byte) ([]byte, error) {
	hash := sha256.New()
	return rsa.DecryptOAEP(hash, rand.Reader, privKey, data, nil)
}

// For ECDSA, we use ECIES (Elliptic Curve Integrated Encryption Scheme)
// This is a hybrid encryption scheme that uses ECDH for key agreement
// and AES-GCM for symmetric encryption

// encryptWithECDSA encrypts data using ECIES with the public key
func encryptWithECDSA(pubKey *ecdsa.PublicKey, data []byte) ([]byte, error) {
	// Generate ephemeral key pair
	ephemeralKey, err := ecdsa.GenerateKey(pubKey.Curve, rand.Reader)
	if err != nil {
		return nil, errors.Wrap(err, "failed to generate ephemeral key")
	}

	// Perform ECDH
	sharedX, _ := pubKey.Curve.ScalarMult(pubKey.X, pubKey.Y, ephemeralKey.D.Bytes())

	// Derive symmetric key using SHA256
	sharedKey := sha256.Sum256(sharedX.Bytes())

	// Encrypt with AES-GCM
	block, err := aes.NewCipher(sharedKey[:])
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.Wrap(err, "failed to generate nonce")
	}

	// Serialize ephemeral public key
	ephemeralPubBytes := ellipticPointToBytes(ephemeralKey.PublicKey.X, ephemeralKey.PublicKey.Y, pubKey.Curve.Params().BitSize)

	// Encrypt the data
	ciphertext := gcm.Seal(nonce, nonce, data, nil)

	// Return: ephemeral_pub_key || ciphertext
	result := make([]byte, len(ephemeralPubBytes)+len(ciphertext))
	copy(result, ephemeralPubBytes)
	copy(result[len(ephemeralPubBytes):], ciphertext)

	return result, nil
}

// decryptWithECDSA decrypts data using ECIES with the private key
func decryptWithECDSA(privKey *ecdsa.PrivateKey, data []byte) ([]byte, error) {
	curve := privKey.Curve
	keySize := (curve.Params().BitSize + 7) / 8

	// Ephemeral public key is 2*keySize bytes (uncompressed point)
	ephemeralPubSize := 2 * keySize
	if len(data) < ephemeralPubSize+NonceSize+AuthTagSize {
		return nil, errors.New("ciphertext too short")
	}

	// Extract ephemeral public key
	ephemeralX, ephemeralY := bytesToEllipticPoint(data[:ephemeralPubSize], keySize)

	// Perform ECDH
	sharedX, _ := curve.ScalarMult(ephemeralX, ephemeralY, privKey.D.Bytes())

	// Derive symmetric key
	sharedKey := sha256.Sum256(sharedX.Bytes())

	// Decrypt with AES-GCM
	block, err := aes.NewCipher(sharedKey[:])
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}

	ciphertext := data[ephemeralPubSize:]
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short for nonce")
	}

	nonce := ciphertext[:nonceSize]
	ciphertext = ciphertext[nonceSize:]

	return gcm.Open(nil, nonce, ciphertext, nil)
}

// Helper functions for elliptic curve point serialization
func ellipticPointToBytes(x, y *big.Int, bitSize int) []byte {
	keySize := (bitSize + 7) / 8
	result := make([]byte, 2*keySize)
	xBytes := x.Bytes()
	yBytes := y.Bytes()
	copy(result[keySize-len(xBytes):keySize], xBytes)
	copy(result[2*keySize-len(yBytes):], yBytes)
	return result
}

func bytesToEllipticPoint(data []byte, keySize int) (x, y *big.Int) {
	if len(data) != 2*keySize {
		return nil, nil
	}

	x = new(big.Int).SetBytes(data[:keySize])
	y = new(big.Int).SetBytes(data[keySize:])
	return x, y
}
