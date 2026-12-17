package operator

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/balboah/wireguard-operator/proto"
	log "github.com/sirupsen/logrus"
)

// IDHandler serves the gateway identity that the sync process registers, so
// clients learn which keys to use. psk may be nil when PSKs are not enabled.
func IDHandler(wgID WgIdentity, psk *PSKDeriver) http.HandlerFunc {
	started := time.Now()
	return func(rw http.ResponseWriter, req *http.Request) {
		defer req.Body.Close()

		switch req.Method {
		case "GET":
			if err := json.NewEncoder(rw).Encode(&proto.IDResponse{
				Started:   started,
				PublicKey: wgID.PublicKey(),
				Port:      wgID.Port(),

				MLKEMPublicKey: psk.EncapsulationKey(),
			}); err != nil {
				log.Error("IDHandler.GET:", err)
				rw.WriteHeader(http.StatusInternalServerError)
				return
			}
		default:
			log.Debugf("IDHandler.%s: StatusMethodNotAllowed", strings.ToUpper(req.Method))
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
	}
}
