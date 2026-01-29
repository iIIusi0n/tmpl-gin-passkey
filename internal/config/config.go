package config

import (
	"os"
	"strings"
	"time"
)

type Config struct {
	HTTPAddr      string
	RPDisplayName string
	RPID          string
	RPOrigins     []string
	CookieName    string
	CookieSecure  bool
	SessionTTL    time.Duration
}

func Load() Config {
	addr := getEnv("HTTP_ADDR", ":8080")
	rpDisplayName := getEnv("RP_DISPLAY_NAME", "Passkey Demo")
	rpID := getEnv("RP_ID", "localhost")

	origins := getEnv("RP_ORIGINS", "")
	if origins == "" {
		origins = getEnv("RP_ORIGIN", "http://localhost:8080")
	}

	rpOrigins := splitAndTrim(origins)
	if len(rpOrigins) == 0 {
		rpOrigins = []string{"http://localhost:8080"}
	}

	cookieName := getEnv("COOKIE_NAME", "passkey_session")
	cookieSecure := getEnv("COOKIE_SECURE", "false") == "true"
	sessionTTL := parseDuration(getEnv("SESSION_TTL", "10m"), 10*time.Minute)

	return Config{
		HTTPAddr:      addr,
		RPDisplayName: rpDisplayName,
		RPID:          rpID,
		RPOrigins:     rpOrigins,
		CookieName:    cookieName,
		CookieSecure:  cookieSecure,
		SessionTTL:    sessionTTL,
	}
}

func getEnv(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}

	return value
}

func splitAndTrim(value string) []string {
	parts := strings.Split(value, ",")
	var out []string
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		out = append(out, item)
	}
	return out
}

func parseDuration(value string, fallback time.Duration) time.Duration {
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}
