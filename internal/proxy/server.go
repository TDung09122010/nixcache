package proxy

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TDung09122010/nixcache/internal/index"
	"github.com/TDung09122010/nixcache/internal/oci"
)

const streamBufSize = 64 * 1024

type Config struct {
	Repo           string
	Registry       string
	ListenAddr     string
	Port           int
	Priority       int
	IndexDir       string
	IndexTTL       time.Duration
	UpstreamCaches []string
	AdminToken     string
}

type Server struct {
	cfg       Config
	ociClient *oci.Client
	store     *index.Store
	indexFile string
	httpCli   *http.Client

	refreshMu   sync.Mutex
	inFlight    bool
	lastRefresh time.Time
}

func NewServer(cfg Config, ociClient *oci.Client) *Server {
	if cfg.IndexDir == "" {
		if cd := os.Getenv("CACHE_DIRECTORY"); cd != "" {
			cfg.IndexDir = cd
		} else if home, err := os.UserHomeDir(); err == nil {
			cfg.IndexDir = filepath.Join(home, ".cache", "nixcache", strings.ReplaceAll(cfg.Repo, "/", "--"))
		} else {
			cfg.IndexDir = os.TempDir()
		}
	}
	if cfg.IndexTTL <= 0 {
		cfg.IndexTTL = 300 * time.Second
	}
	if cfg.Priority <= 0 {
		cfg.Priority = 25
	}
	s := &Server{
		cfg:       cfg,
		ociClient: ociClient,
		store:     index.NewStore(cfg.Repo, cfg.Registry),
		indexFile: filepath.Join(cfg.IndexDir, "cache-index.json"),
		httpCli:   &http.Client{Timeout: 2 * time.Minute},
	}
	if err := s.store.LoadFromFile(s.indexFile); err == nil {
		count, _ := s.store.Stats()
		log.Printf("[nixcache] loaded %d entries from disk cache", count)
	}
	return s
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.AdminToken != "" {
		expected := "Bearer " + s.cfg.AdminToken
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1 {
			return true
		}
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && (host == "127.0.0.1" || host == "::1") {
		return true
	}
	http.Error(w, "forbidden", http.StatusForbidden)
	return false
}

func (s *Server) RefreshIndex(ctx context.Context) (int, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	manifest, err := s.ociClient.GetManifest(ctx, "cache-index")
	if err != nil {
		s.lastRefresh = time.Now()
		return 0, err
	}
	if manifest == nil || len(manifest.Layers) == 0 {
		s.lastRefresh = time.Now()
		count, _ := s.store.Stats()
		return count, nil
	}

	data, err := s.ociClient.GetBlob(ctx, manifest.Layers[0].Digest)
	if err != nil {
		s.lastRefresh = time.Now()
		return 0, err
	}
	if err := s.store.LoadJSON(data); err != nil {
		s.lastRefresh = time.Now()
		return 0, err
	}
	if err := s.store.SaveToFile(s.indexFile, data); err != nil {
		log.Printf("[nixcache] warning: failed saving index cache: %v", err)
	}
	s.lastRefresh = time.Now()
	count, _ := s.store.Stats()
	log.Printf("[nixcache] index refreshed: %d entries", count)
	return count, nil
}

func (s *Server) ensureFresh(_ context.Context) {
	s.refreshMu.Lock()
	if s.inFlight || time.Since(s.lastRefresh) <= s.cfg.IndexTTL {
		s.refreshMu.Unlock()
		return
	}
	s.inFlight = true
	s.refreshMu.Unlock()

	go func() {
		defer func() {
			s.refreshMu.Lock()
			s.inFlight = false
			s.refreshMu.Unlock()
		}()
		rCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := s.RefreshIndex(rCtx); err != nil {
			log.Printf("[nixcache] background refresh error: %v", err)
		}
	}()
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimSuffix(r.URL.Path, "/")
		if p == "" {
			p = "/"
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead:
			switch {
			case p == "/nix-cache-info":
				s.serveCacheInfo(w)
			case p == "/public-key":
				s.servePublicKey(w)
			case p == "/_status":
				if !s.requireAdmin(w, r) {
					return
				}
				s.serveStatus(w)
			case strings.HasSuffix(p, ".narinfo"):
				s.ensureFresh(r.Context())
				s.serveNarInfo(w, r, p)
			case strings.HasPrefix(p, "/nar/"):
				s.ensureFresh(r.Context())
				s.serveNar(w, r, p)
			default:
				http.NotFound(w, r)
			}
		case http.MethodPost:
			if p == "/_refresh" {
				if !s.requireAdmin(w, r) {
					return
				}
				s.handleRefresh(w, r)
				return
			}
			http.NotFound(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (s *Server) serveCacheInfo(w http.ResponseWriter) {
	body := fmt.Sprintf("StoreDir: /nix/store\nWantMassQuery: 1\nPriority: %d\n", s.cfg.Priority)
	w.Header().Set("Content-Type", "text/x-nix-cache-info")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, body)
}

func (s *Server) servePublicKey(w http.ResponseWriter) {
	pk := s.store.PublicKey()
	if pk == "" {
		http.Error(w, "no public key configured", http.StatusNotFound)
		return
	}
	body := pk + "\n"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, body)
}

func (s *Server) serveStatus(w http.ResponseWriter) {
	count, generated := s.store.Stats()
	payload := map[string]any{
		"index_entries":   count,
		"index_generated": generated,
		"index_ttl_sec":   int(s.cfg.IndexTTL.Seconds()),
		"repo":            s.cfg.Repo,
		"priority":        s.cfg.Priority,
		"upstream":        s.cfg.UpstreamCaches,
		"has_public_key":  s.store.PublicKey() != "",
	}
	data, _ := json.MarshalIndent(payload, "", "  ")
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	count, err := s.RefreshIndex(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	data, _ := json.Marshal(map[string]any{"refreshed": true, "entries": count})
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) serveNarInfo(w http.ResponseWriter, r *http.Request, p string) {
	hash := strings.TrimSuffix(strings.TrimPrefix(p, "/"), ".narinfo")
	if entry, ok := s.store.LookupHash(hash); ok && entry.NarInfo != "" {
		w.Header().Set("Content-Type", "text/x-nix-narinfo")
		w.Header().Set("Content-Length", strconv.Itoa(len(entry.NarInfo)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, entry.NarInfo)
		}
		return
	}

	for _, upstream := range s.cfg.UpstreamCaches {
		url := strings.TrimSuffix(upstream, "/") + "/" + hash + ".narinfo"
		req, err := http.NewRequestWithContext(r.Context(), r.Method, url, nil)
		if err != nil {
			continue
		}
		resp, err := s.httpCli.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			w.Header().Set("Content-Type", "text/x-nix-narinfo")
			if resp.ContentLength >= 0 {
				w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
			}
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = io.Copy(w, resp.Body)
			}
			return
		}
		resp.Body.Close()
	}
	http.NotFound(w, r)
}

func narContentType(base string) string {
	switch {
	case strings.HasSuffix(base, ".zst"):
		return "application/zstd"
	case strings.HasSuffix(base, ".xz"):
		return "application/x-xz"
	default:
		return "application/x-nix-nar"
	}
}

func streamCopy(w http.ResponseWriter, resp *http.Response, ct string, headOnly bool) {
	w.Header().Set("Content-Type", ct)
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(http.StatusOK)
	if headOnly {
		return
	}
	buf := make([]byte, streamBufSize)
	_, _ = io.CopyBuffer(w, resp.Body, buf)
}

func (s *Server) serveNar(w http.ResponseWriter, r *http.Request, p string) {
	base := strings.TrimPrefix(p, "/nar/")
	ct := narContentType(base)

	if digest, ok := s.store.LookupNarDigest(base); ok {
		resp, err := s.ociClient.OpenBlobStream(r.Context(), digest)
		if err == nil {
			defer resp.Body.Close()
			streamCopy(w, resp, ct, r.Method == http.MethodHead)
			return
		}
		log.Printf("[nixcache] GHCR stream error for %s (%s): %v", base, digest, err)
	}

	for _, upstream := range s.cfg.UpstreamCaches {
		url := strings.TrimSuffix(upstream, "/") + p
		req, err := http.NewRequestWithContext(r.Context(), r.Method, url, nil)
		if err != nil {
			continue
		}
		resp, err := s.httpCli.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			streamCopy(w, resp, ct, r.Method == http.MethodHead)
			return
		}
		resp.Body.Close()
	}
	http.NotFound(w, r)
}
