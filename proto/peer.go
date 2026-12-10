package proto

import (
	"encoding/json"
	"net"
)

type PeerRequest struct {
	PublicKey []byte `json:"public_key"`
	// PSKCiphertext is the client's ML-KEM-768 ciphertext for the gateway's
	// ML-KEM key. The gateway derives the peer's preshared key from it. Absent
	// means no preshared key.
	PSKCiphertext []byte `json:"psk_ciphertext,omitempty"`
}

type PeerResponse struct {
	VIP4 net.IP `json:"vip_ipv4"`
	VIP6 net.IP `json:"vip_ipv6"`
}

func (r *PeerResponse) String() string {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(b)
}

type PeerReplaceRequest struct {
	Peers []PeerReplacement `json:"peers"`
}

type PeerReplacement struct {
	PublicKey []byte
	VIPs      []net.IP
	// PSKCiphertext as in PeerRequest.
	PSKCiphertext []byte `json:",omitempty"`
}
