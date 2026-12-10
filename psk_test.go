package operator

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/balboah/wireguard-operator/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testDeriver(t *testing.T) *PSKDeriver {
	t.Helper()
	dk, err := LoadOrCreateMLKEMKey(filepath.Join(t.TempDir(), "mlkem.key"))
	if err != nil {
		t.Fatal(err)
	}
	return NewPSKDeriver(dk, dummy{}.PublicKey())
}

// encapsulate does what a client does: encapsulate to the gateway's key and
// derive the PSK it expects the gateway to set.
func encapsulate(t *testing.T, d *PSKDeriver, devicePub []byte) ([]byte, wgtypes.Key) {
	t.Helper()
	ek, err := mlkem.NewEncapsulationKey768(d.EncapsulationKey())
	if err != nil {
		t.Fatal(err)
	}
	shared, ct := ek.Encapsulate()
	psk, err := DerivePSK(shared, devicePub, dummy{}.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return ct, *psk
}

// TestDerivePSKVector pins the derivation so client implementations (the
// dashboard's blockalib, later the apps) can check against the same values.
func TestDerivePSKVector(t *testing.T) {
	shared := bytes.Repeat([]byte{0x01}, 32)
	device := bytes.Repeat([]byte{0x02}, 32)
	gateway := bytes.Repeat([]byte{0x03}, 32)
	psk, err := DerivePSK(shared, device, gateway)
	if err != nil {
		t.Fatal(err)
	}
	const want = "9bbd92ff178fc0ba65f03b931cde89ab2aa83a221c1c5750e4491b675392a0e9"
	if got := hex.EncodeToString(psk[:]); got != want {
		t.Errorf("psk = %s, want %s", got, want)
	}
	other, _ := DerivePSK(shared, gateway, device)
	if *other == *psk {
		t.Error("swapping device and gateway keys must change the PSK")
	}
}

func TestPeerPSK(t *testing.T) {
	d := testDeriver(t)
	device := bytes.Repeat([]byte{0x02}, 32)

	t.Run("round trip", func(t *testing.T) {
		ct, want := encapsulate(t, d, device)
		if got := d.PeerPSK(ct, device); *got != want {
			t.Error("gateway and client derived different PSKs")
		}
	})
	t.Run("ciphertext bound to device", func(t *testing.T) {
		ct, want := encapsulate(t, d, device)
		if got := d.PeerPSK(ct, bytes.Repeat([]byte{0x04}, 32)); *got == want {
			t.Error("a ciphertext reused for another device must not give the same PSK")
		}
	})
	t.Run("no ciphertext clears", func(t *testing.T) {
		if got := d.PeerPSK(nil, device); *got != (wgtypes.Key{}) {
			t.Error("expected the all-zero key")
		}
	})
	t.Run("wrong size", func(t *testing.T) {
		if got := d.PeerPSK([]byte{1, 2, 3}, device); *got != (wgtypes.Key{}) {
			t.Error("expected the all-zero key")
		}
	})
	t.Run("not configured", func(t *testing.T) {
		var none *PSKDeriver
		if _, err := none.derive(make([]byte, mlkem.CiphertextSize768), device); err != ErrPSKUnsupported {
			t.Errorf("err = %v", err)
		}
		if got := none.PeerPSK(make([]byte, mlkem.CiphertextSize768), device); *got != (wgtypes.Key{}) {
			t.Error("expected the all-zero key")
		}
	})
}

func TestLoadOrCreateMLKEMKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mlkem.key")
	first, err := LoadOrCreateMLKEMKey(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	again, err := LoadOrCreateMLKEMKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), again.Bytes()) {
		t.Error("key changed on reload")
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateMLKEMKey(path); err == nil {
		t.Error("expected an error for a truncated seed")
	}
}

func TestPeerHandlerPSK(t *testing.T) {
	d := testDeriver(t)
	wg := dummy{}
	pool, err := NewPool("10.2.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	_, prefix, _ := net.ParseCIDR("fdad:b10c:a::/48")
	h := PeerHandler(wg, dummy{}, pool, prefix, d)

	key, _ := wgtypes.GeneratePrivateKey()
	device := key.PublicKey()
	ct, want := encapsulate(t, d, device[:])

	put := func(ct []byte) int {
		js, _ := json.Marshal(proto.PeerRequest{PublicKey: device[:], PSKCiphertext: ct})
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("PUT", "http://operator/v1/peer", bytes.NewReader(js)))
		return w.Code
	}

	if code := put(ct); code != http.StatusOK {
		t.Fatal(http.StatusText(code))
	}
	if got := wg[device].PresharedKey; got != want {
		t.Error("PUT did not set the PSK")
	}

	// A renewal without a ciphertext must not leave the old PSK behind.
	if code := put(nil); code != http.StatusOK {
		t.Fatal(http.StatusText(code))
	}
	if got := wg[device].PresharedKey; got != (wgtypes.Key{}) {
		t.Error("PUT without a ciphertext kept the PSK")
	}

	// An unusable ciphertext still adds the peer, without a PSK, since the
	// sync process stops on a failed peer write.
	if code := put([]byte("garbage")); code != http.StatusOK {
		t.Errorf("bad ciphertext: %s", http.StatusText(code))
	}
	if got := wg[device].PresharedKey; got != (wgtypes.Key{}) {
		t.Error("bad ciphertext left a PSK")
	}

	// A restart of either side re-syncs through POST, which must keep PSKs.
	js, _ := json.Marshal(proto.PeerReplaceRequest{Peers: []proto.PeerReplacement{{
		PublicKey:     device[:],
		VIPs:          []net.IP{net.ParseIP("10.2.0.9"), net.ParseIP("fdad:b10c:a::9")},
		PSKCiphertext: ct,
	}}})
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest("POST", "http://operator/v1/peer", bytes.NewReader(js)))
	if w.Code != http.StatusOK {
		t.Fatal(http.StatusText(w.Code))
	}
	if got := wg[device].PresharedKey; got != want {
		t.Error("POST did not set the PSK")
	}
}

func TestIDHandlerMLKEM(t *testing.T) {
	d := testDeriver(t)
	w := httptest.NewRecorder()
	IDHandler(dummy{}, d)(w, httptest.NewRequest("GET", "http://operator/v1/id", nil))
	res := proto.IDResponse{}
	if err := json.NewDecoder(w.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(res.MLKEMPublicKey, d.EncapsulationKey()) {
		t.Error("ML-KEM key missing from /v1/id")
	}

	w = httptest.NewRecorder()
	IDHandler(dummy{}, nil)(w, httptest.NewRequest("GET", "http://operator/v1/id", nil))
	if bytes.Contains(w.Body.Bytes(), []byte("mlkem_public_key")) {
		t.Error("gateway without PSK support must not advertise a key")
	}
}
