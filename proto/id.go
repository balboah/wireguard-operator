package proto

import "time"

// IDResponse of the WireGuard external endpoint.
type IDResponse struct {
	Started   time.Time `json:"started"`
	PublicKey []byte    `json:"public_key"`
	Port      int       `json:"port"`
	// MLKEMPublicKey is the ML-KEM-768 encapsulation key clients encrypt a
	// WireGuard preshared key to. Absent when the gateway has no PSK support.
	MLKEMPublicKey []byte `json:"mlkem_public_key,omitempty"`
}
