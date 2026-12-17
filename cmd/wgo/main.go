package main

import (
	"encoding/base64"
	"flag"
	"io/ioutil"
	"net"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	operator "github.com/balboah/wireguard-operator"
	joonix "github.com/joonix/log"
	log "github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
)

const version = "dev"

func main() {
	logLevel := flag.String("log-level", "info", "logging level")
	ifName := flag.String(
		"interface", "wg0", "which WireGuard interface to use")
	ifDelete := flag.Bool(
		"interface-delete", false, "delete specificed interface on exit")
	wgPort := flag.Int("wireguard-port", 51820, "port for incoming WireGuard traffic")
	wgKey := flag.String(
		"wireguard-private-key-file", "", "file with base64 encoded private key")
	tlsKey := flag.String(
		"my-private-key-file", "", "TLS private key file, enables mTLS mode")
	tlsCert := flag.String(
		"my-cert-file", "", "TLS public certificate file, required for mTLS mode")
	clientCert := flag.String(
		"client-cert-file", "", "TLS public certificate for connecting clients, required for mTLS mode")
	listenAddr := flag.String(
		"listen-addr", "127.0.0.1:8080", "listen address for API traffic")
	ip4Addr := flag.String(
		"ip4-addr", "10.143.0.0/16", "tunnel IPv4 network")
	ip6Addr := flag.String(
		"ip6-addr", "fdad:b10c:a::/48", "tunnel IPv6 network")
	mlkemKey := flag.String(
		"mlkem-key-file", "", "ML-KEM-768 seed file for client preshared keys, created when missing; empty disables preshared keys")
	logJSON := flag.Bool("log-json", true, "log json compatible with stackdriver agent")
	flag.Parse()

	if *logJSON {
		log.SetFormatter(joonix.NewFormatter())
	}
	if lvl, err := log.ParseLevel(*logLevel); err != nil {
		log.Fatal(err)
	} else {
		log.SetLevel(lvl)
	}

	// Use existing link or create a new one.
	wg, err := operator.NewWgLink(*ifName)
	if err != nil {
		log.Fatal("main.NewWgLink: ", err)
	}
	// Delete the link on exit.
	if *ifDelete {
		defer func() { wg.Close() }()
	}

	addr4, err := netlink.ParseAddr(*ip4Addr)
	if err != nil {
		log.Fatal("main.ParseAddr4: ", err)
	}
	addr6, err := netlink.ParseAddr(*ip6Addr)
	if err != nil {
		log.Fatal("main.ParseAddr6: ", err)
	}
	if err := wg.AddrAdd(addr4, addr6); err != nil {
		log.Fatal("main.AddrAdd: ", err)
	}

	key, err := ioutil.ReadFile(*wgKey)
	if err != nil {
		log.Fatal("main.ReadFile: ", err)
	}
	c, err := operator.NewWgClient(wg, *wgPort, string(key))
	if err != nil {
		log.Fatal("main.NewWgClient: ", err)
	}

	p, err := poolWithMetrics(operator.NewPool(*ip4Addr))
	if err != nil {
		log.Fatal("main.NewPool: ", err)
	}
	prometheus.MustRegister(p.metricsP)

	_, net6, err := net.ParseCIDR(*ip6Addr)
	if err != nil {
		log.Fatal("main.ParseCIDR6: ", err)
	}

	id := myID{
		port:      *wgPort,
		publicKey: c.PublicKey(),
	}
	var psk *operator.PSKDeriver
	if *mlkemKey != "" {
		dk, err := operator.LoadOrCreateMLKEMKey(*mlkemKey)
		if err != nil {
			log.Fatal("main.LoadOrCreateMLKEMKey: ", err)
		}
		psk = operator.NewPSKDeriver(dk, c.PublicKey())
	}
	prometheus.MustRegister(operator.PSKPeers)

	log.Infof("WireGuard Operator version %s", version)
	log.Infof("Public key: %s", base64.StdEncoding.EncodeToString(c.PublicKey()))

	http.Handle("/metrics", promhttp.Handler())
	http.HandleFunc("/v1/peer", operator.PeerHandler(c, id, p, net6, psk))
	http.HandleFunc("/v1/id", operator.IDHandler(id, psk))
	if *tlsKey != "" {
		err = listenAndServeMutualTLS(*listenAddr, *clientCert, *tlsCert, *tlsKey)
	} else {
		// Without mTLS nothing authenticates the caller, so only loopback may write.
		err = http.ListenAndServe(*listenAddr, operator.LoopbackWritesOnly(http.DefaultServeMux))
	}
	if err != nil {
		log.Fatal(err)
	}
}

type myID struct {
	publicKey []byte
	port      int
}

func (id myID) PublicKey() []byte { return id.publicKey }

func (id myID) Port() int { return id.port }
