package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"iamsim/internal/api"
	"iamsim/internal/audit"
	"iamsim/internal/authz"
	"iamsim/internal/oidc"
	"iamsim/internal/sim"
	"iamsim/internal/store/memory"
)

func main() {
	addr := flag.String("addr", envOrDefault("IAMSIM_ADDR", "127.0.0.1:8080"), "HTTP listen address")
	issuer := flag.String("issuer", envOrDefault("IAMSIM_ISSUER", ""), "OIDC issuer URL (defaults to http://<addr>)")
	scenariosDir := flag.String("scenarios-dir", envOrDefault("IAMSIM_SCENARIOS_DIR", "scenarios"), "Directory containing YAML/JSON scenario files")
	scenario := flag.String("scenario", envOrDefault("IAMSIM_SCENARIO", "ticketsys-dev"), "Initial scenario ID or file path to load")
	relayURL := flag.String("relay-url", envOrDefault("IAMSIM_RELAY_URL", "http://localhost:8081"), "Relay API base URL for inbound mail and customer portal simulation")
	simMode := flag.Bool("sim", true, "Enable simulator controls (/sim/* and dev persona login); set false for strict IAM mode")
	flag.Parse()

	iss := *issuer
	if iss == "" {
		switch {
		case len(*addr) > 0 && (*addr)[0] == ':':
			iss = "http://localhost" + *addr
		case len(*addr) > 10 && (*addr)[:10] == "127.0.0.1:":
			iss = "http://localhost:" + (*addr)[10:]
		default:
			iss = "http://" + *addr
		}
	}

	memStore := memory.New()
	audLogger := audit.New(memStore)

	km, err := oidc.NewKeyManager()
	if err != nil {
		log.Fatalf("init signing keys: %v", err)
	}
	oidcSvc := oidc.NewService(iss, memStore, km, audLogger)
	authzEng := authz.NewEngine(memStore, audLogger)

	var simMgr *sim.Manager
	if *simMode {
		simMgr = sim.NewManager(memStore, audLogger, *scenariosDir)
		if *scenario != "" {
			var loadErr error
			if _, statErr := os.Stat(*scenario); statErr == nil {
				_, loadErr = simMgr.LoadFile(context.Background(), *scenario)
			} else {
				_, loadErr = simMgr.LoadByID(context.Background(), *scenario)
			}
			if loadErr != nil {
				log.Fatalf("load initial scenario %q: %v", *scenario, loadErr)
			}
		}
	} else if *scenario != "" {
		// Even in strict mode, allow initial read-only YAML seeding on startup without exposing /sim/* endpoints.
		seeder := sim.NewManager(memStore, audLogger, *scenariosDir)
		if _, statErr := os.Stat(*scenario); statErr == nil {
			if _, err := seeder.LoadFile(context.Background(), *scenario); err != nil {
				log.Fatalf("seed file %q: %v", *scenario, err)
			}
		} else if _, err := seeder.LoadByID(context.Background(), *scenario); err != nil {
			log.Fatalf("seed scenario %q: %v", *scenario, err)
		}
	}

	srv, err := api.NewServer(api.ServerConfig{
		SimMode:  *simMode,
		RelayURL: *relayURL,
	}, memStore, oidcSvc, authzEng, audLogger, simMgr)
	if err != nil {
		log.Fatalf("init HTTP server: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	absScenarios, _ := filepath.Abs(*scenariosDir)
	modeLabel := "SIMULATOR"
	if !*simMode {
		modeLabel = "STRICT"
	}
	fmt.Printf("IAM_sim running (%s mode)\n", modeLabel)
	fmt.Printf("  Console UI : %s/ui\n", iss)
	fmt.Printf("  Discovery  : %s/.well-known/openid-configuration\n", iss)
	fmt.Printf("  JWKS       : %s/.well-known/jwks.json\n", iss)
	fmt.Printf("  Relay URL  : %s\n", *relayURL)
	fmt.Printf("  Scenarios  : %s (loaded: %s)\n", absScenarios, *scenario)

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	case sig := <-sigCh:
		log.Printf("received %s, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
