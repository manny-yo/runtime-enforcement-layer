package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/remit-platform/runtime-enforcement-layer/internal/api"
	"github.com/remit-platform/runtime-enforcement-layer/internal/audit"
	"github.com/remit-platform/runtime-enforcement-layer/internal/auth"
	"github.com/remit-platform/runtime-enforcement-layer/internal/config"
	"github.com/remit-platform/runtime-enforcement-layer/internal/enforce"
	mcpproxy "github.com/remit-platform/runtime-enforcement-layer/internal/mcp"
	"github.com/remit-platform/runtime-enforcement-layer/internal/passport"
	"github.com/remit-platform/runtime-enforcement-layer/internal/policy"
	"github.com/remit-platform/runtime-enforcement-layer/internal/proxy"
	"github.com/remit-platform/runtime-enforcement-layer/internal/store"
)

func main() {
	cfg := config.Load()
	ctx := context.Background()

	st, err := store.New(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	defer st.Close()

	jwks := passport.NewJWKSProvider(cfg.ControlPlaneURL)
	validator := passport.NewValidator(jwks)
	policyEngine := policy.NewEngine(st, cfg.PolicyRefreshTTL)
	auditor, err := audit.NewAuditor(cfg.OTelServiceName)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	pipeline := enforce.NewPipeline(st, validator, policyEngine, auditor, cfg.RequirePassport)

	switch cfg.Mode {
	case config.ModeSidecar:
		runSidecar(cfg, pipeline)
	case config.ModeMCP:
		runMCP(cfg, pipeline)
	default:
		runCentral(cfg, pipeline)
	}
}

func runCentral(cfg config.Config, pipeline *enforce.Pipeline) {
	mux := http.NewServeMux()
	api.NewHandler(pipeline).Register(mux)

	handler := auth.NewMiddleware(cfg.RequireMTLS, cfg.RequireSigning, cfg.SigningSecret).Wrap(mux)

	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: handler,
	}

	if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		tlsCfg, err := auth.BuildTLSConfig(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSClientCAFile)
		if err != nil {
			log.Fatalf("tls: %v", err)
		}
		if tlsCfg != nil {
			srv.TLSConfig = tlsCfg
		}
		log.Printf("remit-gateway central mode listening on %s (TLS)", cfg.ListenAddr)
		go func() {
			if err := srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && err != http.ErrServerClosed {
				log.Fatalf("server: %v", err)
			}
		}()
	} else {
		log.Printf("remit-gateway central mode listening on %s", cfg.ListenAddr)
		go func() {
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("server: %v", err)
			}
		}()
	}

	waitForShutdown(srv)
}

func runSidecar(cfg config.Config, pipeline *enforce.Pipeline) {
	orgID := os.Getenv("ORGANISATION_ID")
	sessionID := os.Getenv("SESSION_ID")
	passportID := os.Getenv("PASSPORT_ID")
	tokenJWT := os.Getenv("TOKEN_JWT")

	sidecar, err := proxy.NewSidecar(cfg.UpstreamURL, pipeline, orgID, sessionID, passportID, tokenJWT)
	if err != nil {
		log.Fatalf("sidecar: %v", err)
	}

	addr := cfg.ListenAddr
	if addr == ":8443" {
		addr = ":8080"
	}
	log.Printf("remit-gateway sidecar mode listening on %s -> %s", addr, cfg.UpstreamURL)
	srv := &http.Server{Addr: addr, Handler: sidecar}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("sidecar: %v", err)
		}
	}()
	waitForShutdown(srv)
}

func runMCP(cfg config.Config, pipeline *enforce.Pipeline) {
	orgID := os.Getenv("ORGANISATION_ID")
	sessionID := os.Getenv("SESSION_ID")
	passportID := os.Getenv("PASSPORT_ID")
	tokenJWT := os.Getenv("TOKEN_JWT")

	mcpHandler := mcpproxy.NewProxy(pipeline, cfg.MCPUpstreamURL, orgID, sessionID, passportID, tokenJWT)
	addr := ":" + cfg.MCPPort
	log.Printf("remit-gateway MCP proxy mode listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: mcpHandler}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("mcp: %v", err)
		}
	}()
	waitForShutdown(srv)
}

func waitForShutdown(srv *http.Server) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
