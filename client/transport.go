package client

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/scope"
)

type initiatorKey struct{}

// WithInitiator records the origin of the page that started a request. It is
// what scope.Allowed checks; without it the request's own origin is used.
func WithInitiator(ctx context.Context, origin *url.URL) context.Context {
	return context.WithValue(ctx, initiatorKey{}, origin)
}

// Transport is an http.RoundTripper that defers requests whose bound cookie is
// missing, refreshes the session, and then sends them (定義 2.8). It manages
// cookies itself, so use it with an http.Client that has no Jar.
type Transport struct {
	Base     http.RoundTripper
	Jar      *Jar
	Sessions *Manager
	Clock    clock.Clock
	Log      *slog.Logger
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	initiator, _ := ctx.Value(initiatorKey{}).(*url.URL)
	if initiator == nil {
		initiator = &url.URL{Scheme: req.URL.Scheme, Host: req.URL.Host}
	}
	stored := t.Jar.Stored(req.URL)
	deferred := map[string]bool{}
	for _, s := range t.Sessions.Sessions() {
		r := scope.Request{Method: req.Method, URL: req.URL, Initiator: initiator, Cookies: stored, Deferred: deferred}
		if !scope.Defer(r, s, t.Clock.Now()) {
			continue
		}
		deferred[scope.Key(s.Domain, s.ID)] = true
		if res, err := t.Sessions.Refresh(ctx, s.Domain, s.ID); err != nil || res != Refreshed {
			t.Log.Info("dbsc refresh did not complete; sending without the cookie", "result", res, "error", err)
		}
		stored = t.Jar.Stored(req.URL)
	}

	out := req.Clone(ctx)
	out.Header.Del("Cookie")
	for _, c := range t.Jar.Cookies(req.URL) {
		out.AddCookie(c)
	}
	resp, err := t.Base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	t.Jar.SetCookies(req.URL, resp.Cookies())
	if err := t.Sessions.HandleResponse(ctx, resp); err != nil {
		t.Log.Info("dbsc response handling failed", "error", err)
	}
	return resp, nil
}

// Options configures a Client. Zero values take defaults.
type Options struct {
	Base   http.RoundTripper // default http.DefaultTransport
	Clock  clock.Clock       // default clock.Real
	Keys   KeyStore          // default SoftwareKeyStore
	Logger *slog.Logger      // default discards
}

// Client bundles the jar, session manager and transport.
type Client struct {
	Jar       *Jar
	Manager   *Manager
	Transport *Transport
}

// New builds a client.
func New(o Options) *Client {
	if o.Base == nil {
		o.Base = http.DefaultTransport
	}
	if o.Clock == nil {
		o.Clock = clock.Real{}
	}
	if o.Keys == nil {
		o.Keys = SoftwareKeyStore{}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	jar := NewJar(o.Clock)
	m := &Manager{
		base: o.Base, jar: jar, keys: o.Keys, clock: o.Clock, log: o.Logger,
		sessions: map[string]*entry{}, flight: map[string]*call{},
	}
	return &Client{
		Jar:       jar,
		Manager:   m,
		Transport: &Transport{Base: o.Base, Jar: jar, Sessions: m, Clock: o.Clock, Log: o.Logger},
	}
}

// HTTP returns an http.Client that sends through the DBSC transport.
func (c *Client) HTTP() *http.Client { return &http.Client{Transport: c.Transport} }
