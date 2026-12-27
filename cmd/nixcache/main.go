package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TDung09122010/nixcache/internal/oci"
	"github.com/TDung09122010/nixcache/internal/proxy"
	syncdelta "github.com/TDung09122010/nixcache/internal/sync"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func ghToken() string {
	if v := os.Getenv("GITHUB_TOKEN"); v != "" {
		return v
	}
	return os.Getenv("GH_TOKEN")
}

func main() {
	cmd := "serve"
	var args []string
	if len(os.Args) > 1 {
		cmd = os.Args[1]
		args = os.Args[2:]
	}

	repo := envOr("NIXCACHE_REPO", "TDung09122010/nixcache")
	registry := envOr("NIXCACHE_REGISTRY", "ghcr.io")
	port := envInt("NIXCACHE_PORT", 37515)
	listen := envOr("NIXCACHE_LISTEN", "127.0.0.1")
	priority := envInt("NIXCACHE_PRIORITY", 25)
	ttlSec := envInt("NIXCACHE_INDEX_TTL", 300)
	workers := envInt("NIXCACHE_WORKERS", 4)
	upstreamRaw := os.Getenv("NIXCACHE_UPSTREAM")
	if upstreamRaw == "" {
		upstreamRaw = "https://cache.nixos.org"
	}
	upstreams := strings.Fields(upstreamRaw)

	client := oci.NewClient(repo, registry, ghToken())

	switch cmd {
	case "serve":
		runServe(client, proxy.Config{
			Repo:           repo,
			Registry:       registry,
			ListenAddr:     listen,
			Port:           port,
			Priority:       priority,
			IndexDir:       os.Getenv("NIXCACHE_INDEX_DIR"),
			IndexTTL:       time.Duration(ttlSec) * time.Second,
			UpstreamCaches: upstreams,
		})
	case "push":
		if len(args) == 0 {
			log.Fatalf("usage: nixcache push <store-path> [store-path...]")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		tag := envOr("NIXCACHE_TAG", "cache-index")
		count, err := syncdelta.PushPaths(ctx, client, syncdelta.Options{
			Repo:           repo,
			Registry:       registry,
			SigningKeyFile: os.Getenv("NIXCACHE_SIGNING_KEY_FILE"),
			Workers:        workers,
			WorkDir:        os.Getenv("NIXCACHE_WORK_DIR"),
			Tag:            tag,
		}, args)
		if err != nil {
			log.Fatalf("[nixcache] push failed: %v", err)
		}
		fmt.Printf("Uploaded %d new path(s) to %s/%s (tag=%s)\n", count, registry, repo, syncdelta.SanitizeTag(tag))
	case "merge":
		if len(args) == 0 {
			log.Fatalf("usage: nixcache merge <shard-tag> [shard-tag...]")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		added, err := syncdelta.MergeShards(ctx, client, syncdelta.Options{
			Repo:     repo,
			Registry: registry,
		}, args)
		if err != nil {
			log.Fatalf("[nixcache] merge failed: %v", err)
		}
		fmt.Printf("Merged shards into cache-index (+%d net new)\n", added)
	case "status":
		localCall(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/_status", port))
	case "refresh":
		localCall(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/_refresh", port))
	default:
		fmt.Fprintf(os.Stderr, "Usage: nixcache [serve|push <paths...>|merge <tags...>|status|refresh]\n")
		os.Exit(1)
	}
}

func runServe(client *oci.Client, cfg proxy.Config) {
	srv := proxy.NewServer(cfg, client)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := srv.RefreshIndex(ctx); err != nil {
			log.Printf("[nixcache] initial index fetch warning: %v", err)
		}
	}()

	addr := fmt.Sprintf("%s:%d", cfg.ListenAddr, cfg.Port)
	httpSrv := &http.Server{
		Addr:    addr,
		Handler: srv.Handler(),
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		log.Printf("[nixcache] shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	log.Printf("[nixcache] listening on http://%s (repo=%s priority=%d ttl=%s)", addr, cfg.Repo, cfg.Priority, cfg.IndexTTL)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("[nixcache] server error: %v", err)
	}
}

func localCall(method, url string) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		log.Fatalf("%v", err)
	}
	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(os.Stdout, resp.Body)
	if resp.StatusCode >= 400 {
		os.Exit(1)
	}
}
