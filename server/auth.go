package server

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

// ErrAuth reports a failed primary authentication.
var ErrAuth = errors.New("auth: invalid credentials")

const pbkdf2Iter = 10_000

type credential struct {
	salt []byte
	hash []byte
}

// Auth checks demo users' passwords against PBKDF2-SHA256 hashes.
type Auth struct {
	users map[string]credential
	dummy credential // compared for unknown users so timing does not reveal them
}

// NewAuth hashes the given user -> password map.
func NewAuth(users map[string]string) (*Auth, error) {
	a := &Auth{users: map[string]credential{}}
	for u, p := range users {
		c, err := hashPassword(p)
		if err != nil {
			return nil, err
		}
		a.users[u] = c
	}
	d, err := hashPassword("")
	if err != nil {
		return nil, err
	}
	a.dummy = d
	return a, nil
}

func hashPassword(p string) (credential, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return credential{}, err
	}
	h, err := pbkdf2.Key(sha256.New, p, salt, pbkdf2Iter, 32)
	return credential{salt: salt, hash: h}, err
}

// Authenticate returns the user id when the password matches.
func (a *Auth) Authenticate(user, password string) (string, error) {
	c, ok := a.users[user]
	if !ok {
		c = a.dummy
	}
	h, err := pbkdf2.Key(sha256.New, password, c.salt, pbkdf2Iter, 32)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare(h, c.hash) != 1 || !ok || user == "" {
		return "", ErrAuth
	}
	return user, nil
}
