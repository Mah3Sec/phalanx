package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
	"github.com/Mah3sec/phalanx/internal/api"
	"github.com/Mah3sec/phalanx/internal/poller"
	"github.com/Mah3sec/phalanx/internal/store"
)

const usage = `phalanx — community-powered supply chain attack detection

registry (layer 3):
  phalanx scan <pkg[@ver]> [flags]   scan one npm/PyPI package
  phalanx watch <pkg1> [pkg2 ...]    watch packages continuously

source & CI (layer 1+2):
  phalanx scan-repo <owner/repo>     scan GitHub repo for anomalies
  phalanx scan-ci <path>             scan CI/CD workflow files

dependencies (layer 4):
  phalanx confuse-check <manifest>   check for dependency confusion risk

other:
  phalanx test                       run detection tests
  phalanx demo                       replay Axios 2026 attack offline
  phalanx signatures [--update]      list/update community signatures

scan flags:
  --json              JSON output
  --save <file>       save text report
  --save-json <file>  save JSON report

exit codes: 0=clean  1=warning  2=critical
`

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	if len(os.Args) < 2 {
		printBannerUsage()
		os.Exit(0)
	}

	switch os.Args[1] {
	case "scan":
		scanCmd(os.Args[2:])
	case "watch":
		watchCmd(os.Args[2:])
	case "server":
		serverCmd()
	case "demo":
		demoCmd()
	case "test":
		testCmd()
	case "signatures", "sigs":
		signaturesCmd(os.Args[2:])
	case "scan-ci", "ci":
		scanCICmd(os.Args[2:])
	case "scan-repo", "repo":
		scanRepoCmd(os.Args[2:])
	case "confuse-check", "confuse":
		confuseCheckCmd(os.Args[2:])
	case "proxy":
		proxyCmd(os.Args[2:])
	case "ai-scan", "ai":
		aiScanCmd(os.Args[2:])
	case "serve", "agent":
		serveCmd(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("phalanx %s\n", Version)
	case "help", "--help", "-h":
		printBannerUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		fmt.Print(usage)
		os.Exit(1)
	}
}

// serveCmd starts the full server: pollers + API + database.
func serverCmd() {
	log.Println("[phalanx] starting server")

	dsn := env("DATABASE_URL", "postgres://phalanx:phalanx@localhost:5432/phalanx?sslmode=disable")
	addr := env("LISTEN_ADDR", ":8080")
	pollInterval := envDuration("POLL_INTERVAL", 60*time.Second)
	alertThreshold := envFloat("ALERT_THRESHOLD", 40.0)

	npmPackages := []string{"axios", "lodash", "express", "react", "webpack", "typescript"}
	pypiPackages := []string{"requests", "numpy", "boto3", "django", "flask"}

	st, err := store.New(dsn)
	if err != nil {
		log.Fatalf("[phalanx] db init failed: %v", err)
	}

	snapshots := make(chan poller.PackageSnapshot, 100)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	go poller.NewNpmPoller(npmPackages, pollInterval, snapshots).Run(ctx)
	go poller.NewPypiPoller(pypiPackages, pollInterval, snapshots).Run(ctx)
	go runAnalyzer(ctx, snapshots, st, alertThreshold)

	mux := api.New(st)
	srv := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("[phalanx] API listening on %s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[phalanx] server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[phalanx] shutting down...")
	shutdownCtx, c := context.WithTimeout(context.Background(), 10*time.Second)
	defer c()
	srv.Shutdown(shutdownCtx)
}

func runAnalyzer(ctx context.Context, snapshots <-chan poller.PackageSnapshot, st *store.Store, threshold float64) {
	for {
		select {
		case <-ctx.Done():
			return
		case snap := <-snapshots:
			finding := analyzer.Analyze(snap)
			eventID, err := st.SaveFinding(ctx, finding)
			if err != nil {
				log.Printf("[analyzer] save finding error: %v", err)
				continue
			}
			if finding.Score >= threshold {
				alertID, err := st.SaveAlert(ctx, finding, eventID)
				if err != nil {
					log.Printf("[analyzer] save alert error: %v", err)
					continue
				}
				log.Printf("[ALERT] %s/%s@%s score=%.0f alert_id=%d",
					snap.Ecosystem, snap.Name, snap.Version, finding.Score, alertID)
				for _, sig := range finding.Signals {
					log.Printf("  +-- [%s] %.0f pts -- %s", sig.Type, sig.Weight, sig.Evidence)
				}
			}
		}
	}
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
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

func envFloat(key string, fallback float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fallback
	}
	return f
}

func severity(score float64) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}

