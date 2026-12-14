package server

import (
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/genie-ru/dbsc/clock"
)

// Config holds the server parameters. Zero values take the defaults below.
type Config struct {
	CookieName    string            // default "auth_cookie"
	CookieTTL     time.Duration     // T, default 10m
	ChallengeTTL  time.Duration     // Δc, default 2m
	ChallengeBits int               // λ, default 256; must be >= 128 and a multiple of 8
	Clock         clock.Clock       // default clock.Real
	Logger        *slog.Logger      // default discards
	Users         map[string]string // user -> password, demo only
}

func (c Config) withDefaults() Config {
	if c.CookieName == "" {
		c.CookieName = "auth_cookie"
	}
	if c.CookieTTL == 0 {
		c.CookieTTL = 10 * time.Minute
	}
	if c.ChallengeTTL == 0 {
		c.ChallengeTTL = 2 * time.Minute
	}
	if c.ChallengeBits == 0 {
		c.ChallengeBits = 256
	}
	if c.Clock == nil {
		c.Clock = clock.Real{}
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return c
}

// Validate reports a configuration the server must refuse to start with.
func (c Config) Validate() error {
	c = c.withDefaults()
	switch {
	case c.ChallengeBits < 128:
		return fmt.Errorf("server: ChallengeBits %d is below 128", c.ChallengeBits)
	case c.ChallengeBits%8 != 0:
		return fmt.Errorf("server: ChallengeBits %d is not a multiple of 8", c.ChallengeBits)
	case c.CookieTTL < time.Second:
		return fmt.Errorf("server: CookieTTL %v is below one second", c.CookieTTL)
	case c.ChallengeTTL <= 0:
		return fmt.Errorf("server: ChallengeTTL %v must be positive", c.ChallengeTTL)
	}
	return nil
}
