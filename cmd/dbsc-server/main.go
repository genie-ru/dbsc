// Command dbsc-server runs the draft DBSC server over HTTPS with a
// self-signed certificate (secure cookies need TLS).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/genie-ru/dbsc/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	cookieTTL := flag.Duration("cookie-ttl", 10*time.Minute, "short-lived cookie lifetime T")
	challengeTTL := flag.Duration("challenge-ttl", 2*time.Minute, "challenge lifetime Δc")
	user := flag.String("user", "alice", "demo user name")
	password := flag.String("password", "pw-alice", "demo user password")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv, err := server.New(server.Config{
		CookieTTL: *cookieTTL, ChallengeTTL: *challengeTTL,
		Users: map[string]string{*user: *password}, Logger: log,
	})
	if err != nil {
		log.Error("invalid configuration", "error", err)
		os.Exit(2)
	}
	cert, err := selfSigned()
	if err != nil {
		log.Error("certificate", "error", err)
		os.Exit(1)
	}
	hs := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Info("listening", "addr", "https://"+*addr, "cookie_ttl", *cookieTTL, "challenge_ttl", *challengeTTL)
	if err := hs.ListenAndServeTLS("", ""); err != nil {
		log.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// selfSigned makes a one-day certificate for localhost and 127.0.0.1.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "dbsc-draft"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
