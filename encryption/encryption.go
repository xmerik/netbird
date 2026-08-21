package encryption

import (
	"crypto/rand"
	"fmt"
	"sync"

	"golang.org/x/crypto/nacl/box"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const nonceSize = 24

// maxCipherCacheSize bounds precomputed NaCl shared keys. Signal decrypt can
// see an arbitrary remote public key before the box is authenticated; without
// a cap a flood of junk keys would grow the map without bound.
const maxCipherCacheSize = 1024

// A set of tools to encrypt/decrypt messages being sent through the Signal Exchange Service or Management Service
// These tools use Golang crypto package (Curve25519, XSalsa20 and Poly1305 to encrypt and authenticate)
// Wireguard keys are used for encryption

// Cipher is a NaCl box using a precomputed shared key for a single remote public
// key. Precompute is done once; Seal/Open then skip the per-message Curve25519
// scalar multiplication.
type Cipher struct {
	shared       [32]byte
	remotePubKey wgtypes.Key
}

// NewCipher precomputes the shared key for remotePubKey and our privateKey.
func NewCipher(remotePubKey wgtypes.Key, privateKey wgtypes.Key) *Cipher {
	c := &Cipher{remotePubKey: remotePubKey}
	box.Precompute(&c.shared, toByte32(remotePubKey), toByte32(privateKey))
	return c
}

// Encrypt encrypts a message using local Wireguard private key and remote peer's public key.
func Encrypt(msg []byte, peerPublicKey wgtypes.Key, privateKey wgtypes.Key) ([]byte, error) {
	return NewCipher(peerPublicKey, privateKey).Encrypt(msg)
}

// Decrypt decrypts a message that has been encrypted by the remote peer using Wireguard private key and remote peer's public key.
func Decrypt(encryptedMsg []byte, peerPublicKey wgtypes.Key, privateKey wgtypes.Key) ([]byte, error) {
	return NewCipher(peerPublicKey, privateKey).Decrypt(encryptedMsg)
}

// Encrypt encrypts msg, prefixing a random 24-byte nonce.
func (c *Cipher) Encrypt(msg []byte) ([]byte, error) {
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, nonceSize, nonceSize+len(msg)+box.Overhead)
	copy(out, nonce[:])
	return box.SealAfterPrecomputation(out, msg, &nonce, &c.shared), nil
}

// Decrypt decrypts a message produced by Encrypt. The nonce is taken from the
// ciphertext prefix; it is not randomly generated.
func (c *Cipher) Decrypt(encryptedMsg []byte) ([]byte, error) {
	if len(encryptedMsg) < nonceSize {
		return nil, fmt.Errorf("invalid encrypted message length")
	}
	var nonce [nonceSize]byte
	copy(nonce[:], encryptedMsg[:nonceSize])
	opened, ok := box.OpenAfterPrecomputation(nil, encryptedMsg[nonceSize:], &nonce, &c.shared)
	if !ok {
		return nil, fmt.Errorf("failed to decrypt message from peer %s", c.remotePubKey.String())
	}
	return opened, nil
}

// CipherCache holds precomputed Ciphers keyed by remote public key.
type CipherCache struct {
	privateKey wgtypes.Key
	mu         sync.RWMutex
	ciphers    map[wgtypes.Key]*Cipher
}

// NewCipherCache returns a cache bound to our private key.
func NewCipherCache(privateKey wgtypes.Key) *CipherCache {
	return &CipherCache{
		privateKey: privateKey,
		ciphers:    make(map[wgtypes.Key]*Cipher),
	}
}

// For returns the Cipher for remotePubKey, computing it on first use.
func (cc *CipherCache) For(remotePubKey wgtypes.Key) *Cipher {
	cc.mu.RLock()
	c, ok := cc.ciphers[remotePubKey]
	cc.mu.RUnlock()
	if ok {
		return c
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()
	if c, ok = cc.ciphers[remotePubKey]; ok {
		return c
	}
	c = NewCipher(remotePubKey, cc.privateKey)
	cc.putLocked(remotePubKey, c)
	return c
}

// Lookup returns a cached Cipher without computing a new one.
func (cc *CipherCache) Lookup(remotePubKey wgtypes.Key) (*Cipher, bool) {
	if cc == nil {
		return nil, false
	}
	cc.mu.RLock()
	defer cc.mu.RUnlock()
	c, ok := cc.ciphers[remotePubKey]
	return c, ok
}

// Store remembers a Cipher after it has been shown to work (for example after
// a successful decrypt). Safe to call with a nil cache.
func (cc *CipherCache) Store(remotePubKey wgtypes.Key, c *Cipher) {
	if cc == nil || c == nil {
		return
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	cc.putLocked(remotePubKey, c)
}

func (cc *CipherCache) putLocked(remotePubKey wgtypes.Key, c *Cipher) {
	if _, exists := cc.ciphers[remotePubKey]; !exists && len(cc.ciphers) >= maxCipherCacheSize {
		for k := range cc.ciphers {
			delete(cc.ciphers, k)
			break
		}
	}
	cc.ciphers[remotePubKey] = c
}

// Remove drops a cached Cipher. Safe to call for an unknown key.
func (cc *CipherCache) Remove(remotePubKey wgtypes.Key) {
	cc.mu.Lock()
	delete(cc.ciphers, remotePubKey)
	cc.mu.Unlock()
}

// Converts Wireguard key to byte array of size 32 (a format used by the golang crypto package)
func toByte32(key wgtypes.Key) *[32]byte {
	return (*[32]byte)(&key)
}
