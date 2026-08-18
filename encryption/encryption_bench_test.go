package encryption_test

import (
	"testing"

	"github.com/netbirdio/netbird/encryption"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func BenchmarkEncryptDecrypt_PerCall(b *testing.B) {
	local, remote, msg := benchKeysAndMsg(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		enc, err := encryption.Encrypt(msg, remote.PublicKey(), local)
		if err != nil {
			b.Fatal(err)
		}
		_, err = encryption.Decrypt(enc, local.PublicKey(), remote)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptDecrypt_Precomputed(b *testing.B) {
	local, remote, msg := benchKeysAndMsg(b)
	seal := encryption.NewCipher(remote.PublicKey(), local)
	open := encryption.NewCipher(local.PublicKey(), remote)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		enc, err := seal.Encrypt(msg)
		if err != nil {
			b.Fatal(err)
		}
		_, err = open.Decrypt(enc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func benchKeysAndMsg(b *testing.B) (wgtypes.Key, wgtypes.Key, []byte) {
	b.Helper()
	local, err := wgtypes.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	remote, err := wgtypes.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	return local, remote, []byte("netbird-signal-candidate-payload")
}
