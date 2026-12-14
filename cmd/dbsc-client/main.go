// Command dbsc-client logs in to a dbsc-server, registers a session, and then
// calls the protected resource repeatedly so that refreshes become visible.
package main

import (
	"crypto/tls"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/genie-ru/dbsc/client"
)

func main() {
	base := flag.String("url", "https://127.0.0.1:8443", "server base URL")
	user := flag.String("user", "alice", "user name")
	password := flag.String("password", "pw-alice", "password")
	insecure := flag.Bool("insecure", true, "accept the server's self-signed certificate (demo only)")
	repeat := flag.Int("repeat", 3, "number of protected requests")
	interval := flag.Duration("interval", 0, "pause between requests; set above the server's cookie TTL to see refreshes")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: *insecure} //nolint:gosec // demo against a self-signed server
	c := client.New(client.Options{Base: tr, Logger: log})
	hc := c.HTTP()

	resp, err := hc.PostForm(strings.TrimSuffix(*base, "/")+"/login", url.Values{"user": {*user}, "password": {*password}})
	if err != nil {
		log.Error("login", "error", err)
		os.Exit(1)
	}
	resp.Body.Close()
	log.Info("login", "status", resp.StatusCode, "sessions", len(c.Manager.Sessions()))

	for i := range *repeat {
		if i > 0 && *interval > 0 {
			time.Sleep(*interval)
		}
		resp, err := hc.Get(strings.TrimSuffix(*base, "/") + "/api/me")
		if err != nil {
			log.Error("request", "error", err)
			os.Exit(1)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		log.Info("GET /api/me", "n", i+1, "status", resp.StatusCode, "body", strings.TrimSpace(string(body)))
	}
}
