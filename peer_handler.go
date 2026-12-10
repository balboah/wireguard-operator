package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/balboah/wireguard-operator/proto"
	log "github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// PeerHandler adds, replaces and removes peers. psk may be nil, in which case
// requests carrying a preshared key ciphertext are rejected.
func PeerHandler(c WgDeviceConfigurator, wgID WgIdentity, p IPPool, ip6prefix *net.IPNet, psk *PSKDeriver) http.HandlerFunc {
	// FIXME: do we need mutex for client?
	return func(rw http.ResponseWriter, req *http.Request) {
		defer req.Body.Close()

		switch req.Method {
		case "PUT":
			js := proto.PeerRequest{}
			if err := json.NewDecoder(req.Body).Decode(&js); err != nil {
				log.Debug("PeerHandler.PUT: ", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}

			key, err := psk.PeerPSK(js.PSKCiphertext, js.PublicKey)
			if err != nil {
				log.Debug("PeerHandler.PUT: ", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			ip4, ip6, err := putPeer(c, js.PublicKey, key, p, ip6prefix)
			if err != nil {
				log.Error("PeerHandler.PUT: ", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}

			if err := json.NewEncoder(rw).Encode(&proto.PeerResponse{
				VIP4: ip4,
				VIP6: ip6,
			}); err != nil {
				log.Error("PeerHandler.PUT: ", err)
				rw.WriteHeader(http.StatusInternalServerError)
				return
			}
		case "POST":
			js := proto.PeerReplaceRequest{}
			if err := json.NewDecoder(req.Body).Decode(&js); err != nil {
				log.Debug("PeerHandler.POST: ", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}

			if err := replacePeers(c, js.Peers, psk, p, ip6prefix); err != nil {
				log.Error("PeerHandler.POST: ", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
		case "DELETE":
			js := proto.PeerRequest{}
			if err := json.NewDecoder(req.Body).Decode(&js); err != nil {
				log.Debug("PeerHandler.DELETE: ", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := deletePeer(c, js.PublicKey, p); err != nil {
				switch err {
				case ErrPeerNotFound:
					log.Debug("PeerHandler.DELETE: ", err)
				default:
					log.Error("PeerHandler.DELETE: ", err)
					rw.WriteHeader(http.StatusInternalServerError)
				}
				return
			}
		default:
			log.Debugf("PeerHandler.%s: StatusMethodNotAllowed", strings.ToUpper(req.Method))
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	}
}

// putPeer appends the public key with a list of allowed IP adresses and sets
// its preshared key, where the all-zero key means none.
func putPeer(c WgDeviceConfigurator, publicKey []byte, psk *wgtypes.Key, p IPPool, ip6prefix *net.IPNet) (ip4, ip6 net.IP, err error) {
	pk, err := wgtypes.NewKey(publicKey)
	if err != nil {
		return nil, nil, err
	}

	// Free any IPs that this peer already has.
	if err := freeAll(c, pk, p); err != nil {
		// Not found error is expected.
		if err != ErrPeerNotFound {
			return nil, nil, err
		}
	}

	if ip4, err = p.Allocate(); err != nil {
		return nil, nil, err
	}
	// re-use allocated IPv4 with the IPv6 network prefix.
	ip6 = ip4To6(ip4, ip6prefix)

	err = c.ConfigureDevice(wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey: pk,
				AllowedIPs: []net.IPNet{
					net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
					net.IPNet{IP: ip6, Mask: net.CIDRMask(128, 128)},
				},
				ReplaceAllowedIPs: true,
				PresharedKey:      psk,
			},
		},
	})

	return ip4, ip6, err
}

// replacePeers makes the device's peers exactly the given replacements, used
// by the sync process to restore state after either side restarts.
func replacePeers(c WgDeviceConfigurator, replacements []proto.PeerReplacement, psk *PSKDeriver, p IPPool, ip6prefix *net.IPNet) error {
	// Validate input and list all IPs to allocate in pool.
	wgPeers := make([]wgtypes.PeerConfig, len(replacements))
	allocatedIPs := make([]net.IP, len(replacements))
	for n, r := range replacements {
		ip4 := net.IP{}
		ip6 := net.IP{}
		if len(r.VIPs) != 2 {
			return errors.New("invalid replacement: IPs length")
		}
		for _, ip := range r.VIPs {
			if ip.To4() != nil {
				ip4 = ip
				continue
			}
			ip6 = ip
		}
		if ip4.To4() == nil {
			return errors.New("invalid replacement: missing IPv4")
		}
		if ip6.To16() == nil {
			return errors.New("invalid replacement: missing IPv6")
		}
		allocatedIPs[n] = ip4
		pk, err := wgtypes.NewKey(r.PublicKey)
		if err != nil {
			return err
		}
		presharedKey, err := psk.PeerPSK(r.PSKCiphertext, r.PublicKey)
		if err != nil {
			return err
		}
		wgPeers[n] = wgtypes.PeerConfig{
			PublicKey:    pk,
			PresharedKey: presharedKey,
			AllowedIPs: []net.IPNet{
				{IP: ip4, Mask: net.CIDRMask(32, 32)},
				{IP: ip6, Mask: net.CIDRMask(128, 128)},
			},
			ReplaceAllowedIPs: true,
		}
	}
	all, err := c.Peers()
	if err != nil {
		return err
	}

	// List all IPs to free from pool as peer is not part of replacements.
FindRemovedPeers:
	for _, peer := range all {
		for _, r := range replacements {
			if bytes.Equal(r.PublicKey, keyToSlice(peer.PublicKey)) {
				continue FindRemovedPeers
			}
		}
		for _, n := range peer.AllowedIPs {
			if ip := n.IP.To4(); ip != nil {
				// ip6 is derived from ip4 thus don't need to be free'd from pool.
				if err := p.Free(ip); err != nil {
					return err
				}
			}
		}
	}
	if err := p.Remove(allocatedIPs...); err != nil {
		return err
	}

	return c.ConfigureDevice(wgtypes.Config{
		Peers:        wgPeers,
		ReplacePeers: true,
	})
}

// deletePeer frees all IPs in the pool and then removes the peer from wg.
func deletePeer(c WgDeviceConfigurator, publicKey []byte, p IPPool) error {
	pk, err := wgtypes.NewKey(publicKey)
	if err != nil {
		return err
	}
	if err := freeAll(c, pk, p); err != nil {
		// Log but don't return, we can still delete the peer but we got a
		// memory leak in our IP pool if this fails.
		log.Error("deletePeer: ", err)
	}
	return c.ConfigureDevice(wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey: pk,
				Remove:    true,
			},
		},
	})
}

// freeAll loops all IP networks for a peer and frees IPv4 addresses from the pool.
func freeAll(c WgDeviceConfigurator, publicKey wgtypes.Key, p IPPool, n ...net.IPNet) error {
	nets, err := c.ResolvePeerNets(publicKey)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if n.IP.To4() != nil {
			// ip6 is derived from ip4 thus don't need to be free'd from pool.
			if err := p.Free(n.IP.To4()); err != nil {
				return err
			}
		}
	}
	return nil
}
