package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/genie-ru/dbsc/protocol/headers"
	"github.com/genie-ru/dbsc/protocol/instructions"
	"github.com/genie-ru/dbsc/protocol/proof"
)

const (
	registerPath = "/dbsc/register"
	refreshPath  = "/dbsc/refresh"
)

// supportedAlgs are the algorithms offered at registration (assumption A6: never none).
var supportedAlgs = []proof.Alg{proof.ES256}

func (s *Server) routes() {
	s.mux.HandleFunc("POST /login", s.handleLogin)
	s.mux.HandleFunc("POST "+registerPath, s.handleRegister)
	s.mux.HandleFunc("POST "+refreshPath, s.handleRefresh)
	s.mux.Handle("POST /logout", s.guard(http.HandlerFunc(s.handleLogout)))
	s.mux.Handle("GET /api/me", s.guard(http.HandlerFunc(s.handleMe)))
}

// logID is a short, non-reversible label for a session id in logs.
func logID(sid string) string {
	h := sha256.Sum256([]byte(sid))
	return hex.EncodeToString(h[:4])
}

func (s *Server) event(ctx context.Context, name string, attrs ...any) {
	s.log.InfoContext(ctx, "dbsc", append([]any{"event", name}, attrs...)...)
}

// handleLogin performs primary authentication and offers registration (R1).
// No long-lived cookie is set (assumption A7).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	user, err := s.auth.Authenticate(r.PostFormValue("user"), r.PostFormValue("password"))
	if err != nil {
		s.event(r.Context(), "login_failed")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	c0, err := s.challenges.Issue(PurposeRegistration, user)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	algs := make([]string, len(supportedAlgs))
	for i, a := range supportedAlgs {
		algs[i] = string(a)
	}
	v, err := headers.FormatRegistration([]headers.RegistrationEntry{{Algs: algs, Path: registerPath, Challenge: c0}})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(headers.Registration, v)
	s.event(r.Context(), "login", "user", user)
	w.WriteHeader(http.StatusOK)
}

// handleRegister verifies a self-signed proof over a registration challenge
// issued at login, then binds the new session to the proof's key (R1).
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	tok, err := headers.ParseString(r.Header.Get(headers.Response))
	if err != nil {
		s.reject(w, r, http.StatusBadRequest, "register", "missing_proof", "")
		return
	}
	v, err := proof.VerifySelfSigned(tok, supportedAlgs)
	if err != nil {
		code := http.StatusForbidden
		if errors.Is(err, proof.ErrMalformed) {
			code = http.StatusBadRequest
		}
		s.reject(w, r, code, "register", err.Error(), "")
		return
	}
	user, err := s.challenges.Take(v.Claims.JTI, PurposeRegistration)
	if err != nil {
		s.reject(w, r, http.StatusForbidden, "register", err.Error(), "")
		return
	}
	pub, err := v.JWK.PublicKey()
	if err != nil {
		s.reject(w, r, http.StatusBadRequest, "register", err.Error(), "")
		return
	}
	sess, err := s.sessions.Create(user, proof.ES256, pub)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.event(r.Context(), "register", "user", user, "sid", logID(sess.ID))
	s.writeSession(w, r, sess.ID)
}

// handleRefresh implements R2 and R3. Challenge problems, including a bad
// signature, answer 403 with a fresh challenge and never set a cookie.
func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	sid, err := headers.ParseString(r.Header.Get(headers.SessionID))
	if err != nil {
		s.reject(w, r, http.StatusBadRequest, "refresh", "missing_session_id", "")
		return
	}
	sess, ok := s.sessions.Get(sid)
	if !ok {
		s.reject(w, r, http.StatusUnauthorized, "refresh", "unknown_session", sid)
		return
	}
	if sess.State == Terminated {
		s.event(r.Context(), "refresh_terminated", "sid", logID(sid))
		writeJSON(w, http.StatusOK, instructions.Terminate())
		return
	}
	raw := r.Header.Get(headers.Response)
	if raw == "" {
		s.challenge(w, r, sid)
		return
	}
	tok, err := headers.ParseString(raw)
	if err != nil {
		s.reject(w, r, http.StatusBadRequest, "refresh", "malformed_response", sid)
		return
	}
	jti, err := proof.UnverifiedJTI(tok)
	if err != nil {
		s.reject(w, r, http.StatusBadRequest, "refresh", err.Error(), sid)
		return
	}
	// Consume before verifying, so one challenge allows at most one signature attempt.
	if err := s.challenges.Consume(jti, PurposeRefresh, sid); err != nil {
		s.event(r.Context(), "refresh_rejected", "sid", logID(sid), "reason", err.Error())
		s.challenge(w, r, sid)
		return
	}
	if _, err := proof.Verify(tok, sess.Alg, sess.PublicKey); err != nil {
		s.event(r.Context(), "refresh_rejected", "sid", logID(sid), "reason", err.Error())
		s.challenge(w, r, sid)
		return
	}
	s.event(r.Context(), "refresh_ok", "sid", logID(sid))
	s.writeSession(w, r, sid)
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request, sid string) {
	c, err := s.challenges.Issue(PurposeRefresh, sid)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	v, err := headers.FormatChallenge(headers.ChallengeEntry{Challenge: c, SessionID: sid})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(headers.Challenge, v)
	s.event(r.Context(), "challenge_issued", "sid", logID(sid))
	w.WriteHeader(http.StatusForbidden)
}

func (s *Server) reject(w http.ResponseWriter, r *http.Request, code int, op, reason, sid string) {
	attrs := []any{"op", op, "reason", reason, "status", code}
	if sid != "" {
		attrs = append(attrs, "sid", logID(sid))
	}
	s.event(r.Context(), "rejected", attrs...)
	http.Error(w, http.StatusText(code), code)
}

// writeSession issues a fresh short-lived cookie and the session instructions.
func (s *Server) writeSession(w http.ResponseWriter, r *http.Request, sid string) {
	c, err := s.cookies.Issue(sid)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	f := false
	in := instructions.Instructions{
		SessionIdentifier: sid,
		RefreshURL:        refreshPath,
		Scope:             &instructions.Scope{Origin: scheme + "://" + r.Host, IncludeSite: &f},
		Credentials: []instructions.Credential{{
			Type: "cookie", Name: s.cfg.CookieName, Attributes: "Path=/; Secure; HttpOnly; SameSite=Lax",
		}},
	}
	http.SetCookie(w, c)
	writeJSON(w, http.StatusOK, in)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

type sidKey struct{}

// guard admits a request only with a live short-lived cookie (R4). No other
// credential is consulted (assumption A7).
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(s.cfg.CookieName)
		if err != nil {
			s.reject(w, r, http.StatusUnauthorized, "access", "no_cookie", "")
			return
		}
		sid, err := s.cookies.Lookup(c.Value)
		if err != nil {
			s.reject(w, r, http.StatusUnauthorized, "access", err.Error(), "")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sidKey{}, sid)))
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sid := r.Context().Value(sidKey{}).(string)
	s.sessions.Terminate(sid)
	s.cookies.RevokeSession(sid)
	s.challenges.RevokeSubject(PurposeRefresh, sid)
	s.event(r.Context(), "logout", "sid", logID(sid))
	http.SetCookie(w, &http.Cookie{Name: s.cfg.CookieName, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sid := r.Context().Value(sidKey{}).(string)
	sess, _ := s.sessions.Get(sid)
	writeJSON(w, http.StatusOK, map[string]string{"user": sess.UserID})
}
