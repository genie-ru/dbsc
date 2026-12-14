// Package server implements a DBSC server: primary login, session
// registration (rule R1), challenges (R2), refresh (R3) and access checks (R4)
// as defined in the DBSC notes §4.
package server

import (
	"log/slog"
	"net/http"

	"github.com/genie-ru/dbsc/clock"
)

// Server is an http.Handler serving the DBSC endpoints and a protected resource.
type Server struct {
	cfg        Config
	clock      clock.Clock
	log        *slog.Logger
	auth       *Auth
	challenges *Challenges
	sessions   *Sessions
	cookies    *Cookies
	mux        *http.ServeMux
}

// New validates cfg and builds a server.
func New(cfg Config) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()
	auth, err := NewAuth(cfg.Users)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:        cfg,
		clock:      cfg.Clock,
		log:        cfg.Logger,
		auth:       auth,
		challenges: NewChallenges(cfg.Clock, cfg.ChallengeTTL, cfg.ChallengeBits),
		sessions:   NewSessions(),
		cookies:    NewCookies(cfg.Clock, cfg.CookieTTL, cfg.CookieName),
		mux:        http.NewServeMux(),
	}
	s.routes()
	return s, nil
}

// ServeHTTP dispatches to the server's routes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }
