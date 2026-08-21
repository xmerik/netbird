package encryption

import (
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestCipherCacheBoundsSize(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cc := NewCipherCache(priv)

	for i := 0; i < maxCipherCacheSize+8; i++ {
		k, err := wgtypes.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		cc.For(k)
	}

	cc.mu.RLock()
	n := len(cc.ciphers)
	cc.mu.RUnlock()
	if n > maxCipherCacheSize {
		t.Fatalf("cache grew to %d, want <= %d", n, maxCipherCacheSize)
	}
}

func TestCipherCacheStoreAfterLookupMiss(t *testing.T) {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cc := NewCipherCache(priv)

	if _, ok := cc.Lookup(peer.PublicKey()); ok {
		t.Fatal("expected lookup miss")
	}

	c := NewCipher(peer.PublicKey(), priv)
	cc.Store(peer.PublicKey(), c)
	got, ok := cc.Lookup(peer.PublicKey())
	if !ok || got != c {
		t.Fatal("expected stored cipher")
	}
}
