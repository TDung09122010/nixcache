package index

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Entry struct {
	Name      string `json:"name"`
	NarInfo   string `json:"narinfo"`
	NarDigest string `json:"nar_digest"`
	NarSize   int64  `json:"nar_size"`
	Added     string `json:"added"`
}

type Index struct {
	Version   int              `json:"version"`
	Repo      string           `json:"repo"`
	Registry  string           `json:"registry"`
	Image     string           `json:"image"`
	Generated string           `json:"generated"`
	PublicKey string           `json:"public_key"`
	Entries   map[string]Entry `json:"entries"`
	GCRoots   []string         `json:"gc_roots"`
}

func NewIndex(repo, registry string) Index {
	return Index{
		Version:   1,
		Repo:      repo,
		Registry:  registry,
		Image:     registry + "/" + repo + "/nix-cache",
		Generated: time.Now().UTC().Format(time.RFC3339),
		Entries:   map[string]Entry{},
		GCRoots:   []string{},
	}
}

type Store struct {
	mu        sync.RWMutex
	idx       Index
	narByBase map[string]string // O(1): nar/<basename> -> sha256:...
}

func NewStore(repo, registry string) *Store {
	return &Store{
		idx:       NewIndex(repo, registry),
		narByBase: map[string]string{},
	}
}

func buildNarMap(entries map[string]Entry) map[string]string {
	m := make(map[string]string, len(entries))
	for _, e := range entries {
		for _, line := range strings.Split(e.NarInfo, "\n") {
			if after, ok := strings.CutPrefix(line, "URL: nar/"); ok {
				base := strings.TrimSpace(after)
				if base != "" && e.NarDigest != "" {
					m[base] = e.NarDigest
				}
				break
			}
		}
	}
	return m
}

func (s *Store) LoadJSON(data []byte) error {
	var next Index
	if err := json.Unmarshal(data, &next); err != nil {
		return err
	}
	if next.Entries == nil {
		next.Entries = map[string]Entry{}
	}
	if next.GCRoots == nil {
		next.GCRoots = []string{}
	}
	narMap := buildNarMap(next.Entries)

	s.mu.Lock()
	s.idx = next
	s.narByBase = narMap
	s.mu.Unlock()
	return nil
}

func (s *Store) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return s.LoadJSON(data)
}

func (s *Store) SaveToFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) LookupHash(storeHash string) (Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.idx.Entries[storeHash]
	return e, ok
}

func (s *Store) LookupNarDigest(narBase string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.narByBase[narBase]
	return d, ok
}

func (s *Store) PublicKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.idx.PublicKey
}

func (s *Store) Stats() (count int, generated string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.idx.Entries), s.idx.Generated
}

func (idx *Index) Merge(newEntries map[string]Entry, newRoots []string, publicKey string) {
	if idx.Entries == nil {
		idx.Entries = map[string]Entry{}
	}
	for k, v := range newEntries {
		idx.Entries[k] = v
	}
	if publicKey != "" {
		idx.PublicKey = publicKey
	}
	rootSet := make(map[string]struct{}, len(idx.GCRoots)+len(newRoots))
	for _, r := range idx.GCRoots {
		if r != "" {
			rootSet[r] = struct{}{}
		}
	}
	for _, r := range newRoots {
		if r != "" {
			rootSet[r] = struct{}{}
		}
	}
	roots := make([]string, 0, len(rootSet))
	for r := range rootSet {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	idx.GCRoots = roots
	idx.Generated = time.Now().UTC().Format(time.RFC3339)
}

func (idx Index) Marshal() ([]byte, error) {
	return json.MarshalIndent(idx, "", "  ")
}
