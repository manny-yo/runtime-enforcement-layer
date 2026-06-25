package config

import (
	"os"
	"strconv"
	"time"
)

type Mode string

const (
	ModeCentral Mode = "central"
	ModeMCP     Mode = "mcp"
	ModeSidecar Mode = "sidecar"
)

type Config struct {
	Mode              Mode
	ListenAddr        string
	DatabaseURL       string
	ControlPlaneURL   string
	PolicyRefreshTTL  time.Duration
	RequirePassport   bool
	RequireMTLS       bool
	TLSCertFile       string
	TLSKeyFile        string
	TLSClientCAFile   string
	SigningSecret     string
	RequireSigning    bool
	UpstreamURL       string
	MCPUpstreamURL    string
	MCPPort           string
	OTelServiceName   string
	PolicyStaleMaxAge time.Duration
}

func Load() Config {
	return Config{
		Mode:              Mode(getEnv("MODE", string(ModeCentral))),
		ListenAddr:        getEnv("LISTEN_ADDR", ":8443"),
		DatabaseURL:       getEnv("DATABASE_URL", "postgresql://scopelock:scopelock@localhost:5433/scopelock"),
		ControlPlaneURL:   getEnv("CONTROL_PLANE_URL", "http://localhost:3001"),
		PolicyRefreshTTL:  getDurationEnv("POLICY_REFRESH_TTL", 30*time.Second),
		RequirePassport:   getBoolEnv("REQUIRE_PASSPORT", false),
		RequireMTLS:       getBoolEnv("REQUIRE_MTLS", false),
		TLSCertFile:       getEnv("TLS_CERT_FILE", ""),
		TLSKeyFile:        getEnv("TLS_KEY_FILE", ""),
		TLSClientCAFile:   getEnv("TLS_CLIENT_CA_FILE", ""),
		SigningSecret:     getEnv("SIGNING_SECRET", ""),
		RequireSigning:    getBoolEnv("REQUIRE_SIGNING", false),
		UpstreamURL:       getEnv("UPSTREAM_URL", "http://localhost:9000"),
		MCPUpstreamURL:    getEnv("MCP_UPSTREAM_URL", ""),
		MCPPort:           getEnv("MCP_PORT", "8090"),
		OTelServiceName:   getEnv("OTEL_SERVICE_NAME", "remit-gateway"),
		PolicyStaleMaxAge: getDurationEnv("POLICY_STALE_MAX_AGE", 5*time.Minute),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getBoolEnv(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
