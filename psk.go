package operator

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// pskInfo labels the HKDF output so a shared secret is never reused as key
// material for anything else. Clients derive the PSK with the same label.
const pskInfo = "blokada wg psk v1"

// ErrPSKUnsupported is returned when a peer asks for a preshared key but this
// operator was started without an ML-KEM key.
var ErrPSKUnsupported = errors.New("preshared key requested but no ML-KEM key is configured")

// PSKPeers counts peer writes by preshared key outcome: set, none, or error
// (a ciphertext that could not be used). A wrong PSK gives a silent handshake
// failure, so this is where to look first.
var PSKPeers = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "wgo_peer_psk_total",
	Help: "Peers configured, by whether they got a preshared key.",
}, []string{"psk"})

// PSKDeriver turns a client's ML-KEM ciphertext into the peer's WireGuard
// preshared key. It exists so that the post-quantum secret stays on the
// gateway: the client encapsulates to this gateway's ML-KEM key, only the
// ciphertext passes through the api and Firestore, and only the gateway and
// the client can derive the PSK.
type PSKDeriver struct {
	dk         *mlkem.DecapsulationKey768
	gatewayPub []byte
}

// NewPSKDeriver binds an ML-KEM key to this gateway's WireGuard public key,
// which goes into every derived PSK.
func NewPSKDeriver(dk *mlkem.DecapsulationKey768, gatewayPub []byte) *PSKDeriver {
	return &PSKDeriver{dk: dk, gatewayPub: gatewayPub}
}

// LoadOrCreateMLKEMKey reads the 64 byte ML-KEM-768 seed at path, creating it
// when missing. The key must outlive pod restarts, since stored lease
// ciphertexts can only be opened with the key they were made for.
func LoadOrCreateMLKEMKey(path string) (*mlkem.DecapsulationKey768, error) {
	seed, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, mlkem.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		// O_EXCL so two starting processes cannot both write a key.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(seed); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(seed) != mlkem.SeedSize {
		return nil, fmt.Errorf("ML-KEM seed in %s is %d bytes, want %d", path, len(seed), mlkem.SeedSize)
	}
	return mlkem.NewDecapsulationKey768(seed)
}

// EncapsulationKey is the public half that clients encapsulate to.
func (d *PSKDeriver) EncapsulationKey() []byte {
	if d == nil {
		return nil
	}
	return d.dk.EncapsulationKey().Bytes()
}

// PeerPSK returns the preshared key to set on a peer. Without a ciphertext it
// returns the all-zero key, which WireGuard treats as no PSK, so a lease
// written without one also clears a PSK left from an earlier lease.
//
// It never fails: a ciphertext that can't be used gives the zero key, so the
// peer is still written (and can't connect) instead of the whole request
// failing. The sync process treats a failed peer write as fatal, so one bad
// lease, or a key file missing after a misconfiguration, would otherwise take
// down every peer on the gateway at its next restart.
func (d *PSKDeriver) PeerPSK(ciphertext, devicePub []byte) *wgtypes.Key {
	if len(ciphertext) == 0 {
		PSKPeers.WithLabelValues("none").Inc()
		return &wgtypes.Key{}
	}
	psk, err := d.derive(ciphertext, devicePub)
	if err != nil {
		PSKPeers.WithLabelValues("error").Inc()
		log.WithError(err).WithField("public_key", devicePub).Warn("PeerPSK: peer configured without its preshared key")
		return &wgtypes.Key{}
	}
	PSKPeers.WithLabelValues("set").Inc()
	return psk
}

func (d *PSKDeriver) derive(ciphertext, devicePub []byte) (*wgtypes.Key, error) {
	if d == nil {
		return nil, ErrPSKUnsupported
	}
	shared, err := d.dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	return DerivePSK(shared, devicePub, d.gatewayPub)
}

// DerivePSK binds the ML-KEM shared secret to both WireGuard public keys, so
// a ciphertext copied onto another device's lease, or replayed to another
// gateway, yields a different key.
func DerivePSK(shared, devicePub, gatewayPub []byte) (*wgtypes.Key, error) {
	info := pskInfo + string(devicePub) + string(gatewayPub)
	b, err := hkdf.Key(sha256.New, shared, nil, info, wgtypes.KeyLen)
	if err != nil {
		return nil, err
	}
	k, err := wgtypes.NewKey(b)
	if err != nil {
		return nil, err
	}
	return &k, nil
}
