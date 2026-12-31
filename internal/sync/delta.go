package syncdelta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TDung09122010/nixcache/internal/index"
	"github.com/TDung09122010/nixcache/internal/oci"
)

const nixBase32Alphabet = "0123456789abcdfghijklmnpqrsvwxyz"

type Options struct {
	Repo               string
	Registry           string
	SigningKeyFile     string
	Workers            int
	WorkDir            string
	Tag                string // target OCI tag ("cache-index" by default, or "shard-<pkg>")
	ExcludedKeyPattern string // optional regex for signing keys to ignore
}

func SanitizeTag(tag string) string {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "cache-index"
	}
	var b strings.Builder
	for _, r := range tag {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if out == "" {
		return "cache-index"
	}
	if len(out) > 128 {
		sum := sha256.Sum256([]byte(tag))
		suffix := "-" + hex.EncodeToString(sum[:4])
		out = strings.TrimRight(out[:128-len(suffix)], ".-") + suffix
	}
	return out
}

func encodeNixBase32(src []byte) string {
	if len(src) == 0 {
		return ""
	}
	outLen := (len(src)*8-1)/5 + 1
	out := make([]byte, outLen)
	for n := outLen - 1; n >= 0; n-- {
		b := n * 5
		i := b / 8
		j := b % 8
		c := src[i] >> j
		if i+1 < len(src) {
			c |= src[i+1] << (8 - j)
		}
		out[outLen-1-n] = nixBase32Alphabet[c&0x1f]
	}
	return string(out)
}

func loadIndexTag(ctx context.Context, client *oci.Client, repo, registry, tag string) (index.Index, bool) {
	idx := index.NewIndex(repo, registry)
	manifest, err := client.GetManifest(ctx, tag)
	if err != nil || manifest == nil || len(manifest.Layers) == 0 {
		return idx, false
	}
	data, err := client.GetBlob(ctx, manifest.Layers[0].Digest)
	if err != nil {
		return idx, false
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		return index.NewIndex(repo, registry), false
	}
	if idx.Entries == nil {
		idx.Entries = map[string]index.Entry{}
	}
	return idx, true
}

func publishIndexTag(ctx context.Context, client *oci.Client, idx index.Index, tag string) error {
	indexBytes, err := idx.Marshal()
	if err != nil {
		return err
	}
	indexDigest, indexSize, err := client.PushBlobBytes(ctx, indexBytes)
	if err != nil {
		return err
	}
	cfgDigest, cfgSize, err := client.PushBlobBytes(ctx, []byte("{}"))
	if err != nil {
		return err
	}
	manifest := oci.BuildIndexManifest(cfgDigest, cfgSize, indexDigest, indexSize)
	return client.PutManifest(ctx, tag, manifest)
}

type nixPathInfo struct {
	Path       string   `json:"path"`
	NarHash    string   `json:"narHash"`
	NarSize    int64    `json:"narSize"`
	References []string `json:"references"`
	Deriver    string   `json:"deriver"`
	Signatures []string `json:"signatures"`
	Sigs       []string `json:"sigs"`
}

func (p nixPathInfo) allSigs() []string {
	if len(p.Signatures) > 0 {
		return p.Signatures
	}
	return p.Sigs
}

func (p nixPathInfo) hasNonExcludedSig(excl *regexp.Regexp) bool {
	for _, sig := range p.allSigs() {
		if excl == nil || !excl.MatchString(sig) {
			return true
		}
	}
	return false
}

func storeHash(storePath string) string {
	base := filepath.Base(storePath)
	if len(base) >= 32 {
		return base[:32]
	}
	return base
}

func storeName(storePath string) string {
	base := filepath.Base(storePath)
	if _, after, ok := strings.Cut(base, "-"); ok {
		return after
	}
	return base
}

func parsePathInfoList(data []byte) ([]nixPathInfo, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []nixPathInfo
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var obj map[string]nixPathInfo
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	out := make([]nixPathInfo, 0, len(obj))
	for k, v := range obj {
		if v.Path == "" {
			v.Path = k
		}
		out = append(out, v)
	}
	return out, nil
}

func queryClosure(ctx context.Context, roots []string) ([]nixPathInfo, error) {
	args := append([]string{"path-info", "--json", "--json-format", "1", "--recursive"}, roots...)
	cmd := exec.CommandContext(ctx, "nix", args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nix path-info --recursive: %w", err)
	}
	return parsePathInfoList(out)
}

func queryPaths(ctx context.Context, paths []string) ([]nixPathInfo, error) {
	args := append([]string{"path-info", "--json", "--json-format", "1"}, paths...)
	cmd := exec.CommandContext(ctx, "nix", args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("nix path-info: %w", err)
	}
	return parsePathInfoList(out)
}

func derivePublicKey(ctx context.Context, secretKeyFile string) (string, error) {
	if secretKeyFile == "" {
		return "", nil
	}
	secretData, err := os.ReadFile(secretKeyFile)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "nix", "key", "convert-secret-to-public")
	cmd.Stdin = bytes.NewReader(secretData)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func signPaths(ctx context.Context, secretKeyFile string, paths []string) error {
	if secretKeyFile == "" || len(paths) == 0 {
		return nil
	}
	args := append([]string{"store", "sign", "--key-file", secretKeyFile}, paths...)
	cmd := exec.CommandContext(ctx, "nix", args...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func pickCompressor() (name, ext, compression string, args []string) {
	if _, err := exec.LookPath("zstd"); err == nil {
		return "zstd", ".nar.zst", "zstd", []string{"-T0", "-3", "-q"}
	}
	return "xz", ".nar.xz", "xz", []string{"-T0", "-1"}
}

func dumpCompressAndHash(ctx context.Context, storePath, outFile, compBin string, compArgs []string) (string, error) {
	out, err := os.Create(outFile)
	if err != nil {
		return "", err
	}
	defer out.Close()

	hasher := sha256.New()
	dumpCmd := exec.CommandContext(ctx, "nix-store", "--dump", storePath)
	compCmd := exec.CommandContext(ctx, compBin, compArgs...)

	pipe, err := dumpCmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	compCmd.Stdin = pipe
	compCmd.Stdout = io.MultiWriter(out, hasher)
	compCmd.Stderr = os.Stderr
	dumpCmd.Stderr = os.Stderr

	if err := compCmd.Start(); err != nil {
		return "", err
	}
	if err := dumpCmd.Start(); err != nil {
		_ = compCmd.Process.Kill()
		return "", err
	}
	compErr := compCmd.Wait()
	dumpErr := dumpCmd.Wait()
	if dumpErr != nil {
		return "", fmt.Errorf("nix-store --dump %s: %w", storePath, dumpErr)
	}
	if compErr != nil {
		return "", fmt.Errorf("%s %s: %w", compBin, storePath, compErr)
	}
	return encodeNixBase32(hasher.Sum(nil)), nil
}

func formatNarInfo(info nixPathInfo, hash, ext, compression, fileHash string, fileSize int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "StorePath: %s\n", info.Path)
	fmt.Fprintf(&b, "URL: nar/%s%s\n", hash, ext)
	fmt.Fprintf(&b, "Compression: %s\n", compression)
	fmt.Fprintf(&b, "FileHash: sha256:%s\n", fileHash)
	fmt.Fprintf(&b, "FileSize: %d\n", fileSize)
	fmt.Fprintf(&b, "NarHash: %s\n", info.NarHash)
	fmt.Fprintf(&b, "NarSize: %d\n", info.NarSize)

	if len(info.References) > 0 {
		refs := make([]string, 0, len(info.References))
		for _, r := range info.References {
			refs = append(refs, filepath.Base(r))
		}
		fmt.Fprintf(&b, "References: %s\n", strings.Join(refs, " "))
	}
	if info.Deriver != "" {
		fmt.Fprintf(&b, "Deriver: %s\n", filepath.Base(info.Deriver))
	}
	for _, sig := range info.allSigs() {
		fmt.Fprintf(&b, "Sig: %s\n", sig)
	}
	return b.String()
}

func PushPaths(ctx context.Context, client *oci.Client, opts Options, rootPaths []string) (int, error) {
	if len(rootPaths) == 0 {
		return 0, fmt.Errorf("no store paths provided")
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	var exclRe *regexp.Regexp
	if opts.ExcludedKeyPattern != "" {
		var err error
		exclRe, err = regexp.Compile(opts.ExcludedKeyPattern)
		if err != nil {
			return 0, fmt.Errorf("invalid ExcludedKeyPattern %q: %w", opts.ExcludedKeyPattern, err)
		}
	}

	workDir := opts.WorkDir
	if workDir == "" {
		var err error
		workDir, err = os.MkdirTemp("", "nixcache-*")
		if err != nil {
			return 0, err
		}
		defer os.RemoveAll(workDir)
	}

	targetTag := SanitizeTag(opts.Tag)

	mainIdx, _ := loadIndexTag(ctx, client, opts.Repo, opts.Registry, "cache-index")
	log.Printf("[nixcache] main cache-index entries: %d (target tag: %s)", len(mainIdx.Entries), targetTag)

	idx := mainIdx
	if targetTag != "cache-index" {
		idx, _ = loadIndexTag(ctx, client, opts.Repo, opts.Registry, targetTag)
		log.Printf("[nixcache] existing shard %s entries: %d", targetTag, len(idx.Entries))
	}

	closure, err := queryClosure(ctx, rootPaths)
	if err != nil {
		return 0, err
	}

	var toUploadPaths []string
	seen := map[string]struct{}{}
	for _, p := range closure {
		if p.Path == "" || p.hasNonExcludedSig(exclRe) {
			continue
		}
		h := storeHash(p.Path)
		if _, exists := mainIdx.Entries[h]; exists {
			continue
		}
		if _, exists := idx.Entries[h]; exists {
			continue
		}
		if _, dup := seen[p.Path]; dup {
			continue
		}
		seen[p.Path] = struct{}{}
		toUploadPaths = append(toUploadPaths, p.Path)
	}
	sort.Strings(toUploadPaths)

	if len(toUploadPaths) == 0 {
		log.Printf("[nixcache] nothing to upload — all closure paths are signed or already cached")
		return 0, nil
	}
	log.Printf("[nixcache] locally-built paths to upload: %d", len(toUploadPaths))

	// Abort push if signing fails so unsigned paths are never published to require-sigs clients
	publicKey := ""
	if opts.SigningKeyFile != "" {
		if err := signPaths(ctx, opts.SigningKeyFile, toUploadPaths); err != nil {
			return 0, fmt.Errorf("aborting push: signing failed: %w", err)
		}
		log.Printf("[nixcache] signed %d paths", len(toUploadPaths))

		pk, err := derivePublicKey(ctx, opts.SigningKeyFile)
		if err != nil {
			log.Printf("[nixcache] warning: could not derive public key: %v", err)
		} else {
			publicKey = pk
		}
	}

	// Query only the paths being uploaded (non-recursive) to capture fresh signatures
	signedInfos, err := queryPaths(ctx, toUploadPaths)
	if err != nil {
		return 0, err
	}
	infoByPath := make(map[string]nixPathInfo, len(signedInfos))
	for _, info := range signedInfos {
		infoByPath[info.Path] = info
	}

	compBin, ext, compression, compArgs := pickCompressor()
	log.Printf("[nixcache] compressing with %s (%s) using %d worker(s)", compBin, ext, opts.Workers)

	type result struct {
		hash  string
		entry index.Entry
		err   error
	}
	jobs := make(chan string, len(toUploadPaths))
	for _, p := range toUploadPaths {
		jobs <- p
	}
	close(jobs)

	results := make([]result, 0, len(toUploadPaths))
	var resMu sync.Mutex
	var wg sync.WaitGroup
	now := time.Now().UTC().Format(time.RFC3339)

	for i := 0; i < opts.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for storePath := range jobs {
				h := storeHash(storePath)
				info, ok := infoByPath[storePath]
				if !ok {
					resMu.Lock()
					results = append(results, result{hash: h, err: fmt.Errorf("missing path-info for %s", storePath)})
					resMu.Unlock()
					continue
				}
				narFile := filepath.Join(workDir, h+ext)
				fileHash, err := dumpCompressAndHash(ctx, storePath, narFile, compBin, compArgs)
				if err != nil {
					_ = os.Remove(narFile)
					resMu.Lock()
					results = append(results, result{hash: h, err: err})
					resMu.Unlock()
					continue
				}
				digest, size, err := client.PushBlobFile(ctx, narFile)
				_ = os.Remove(narFile)
				if err != nil {
					resMu.Lock()
					results = append(results, result{hash: h, err: err})
					resMu.Unlock()
					continue
				}

				narInfo := formatNarInfo(info, h, ext, compression, fileHash, size)
				resMu.Lock()
				results = append(results, result{
					hash: h,
					entry: index.Entry{
						Name:      storeName(storePath),
						NarInfo:   narInfo,
						NarDigest: digest,
						NarSize:   size,
						Added:     now,
					},
				})
				resMu.Unlock()
				log.Printf("[nixcache] uploaded %s-%s (%d bytes)", h, storeName(storePath), size)
			}
		}()
	}
	wg.Wait()

	newEntries := map[string]index.Entry{}
	failures := 0
	for _, r := range results {
		if r.err != nil {
			failures++
			log.Printf("[nixcache] error %s: %v", r.hash, r.err)
			continue
		}
		newEntries[r.hash] = r.entry
	}
	if len(newEntries) == 0 {
		return 0, fmt.Errorf("all %d upload(s) failed", failures)
	}

	newRoots := make([]string, 0, len(rootPaths))
	for _, p := range rootPaths {
		newRoots = append(newRoots, storeHash(p))
	}
	idx.Merge(newEntries, newRoots, publicKey)

	if err := publishIndexTag(ctx, client, idx, targetTag); err != nil {
		return len(newEntries), err
	}

	log.Printf("[nixcache] tag %s updated: %d new, %d total, %d failed", targetTag, len(newEntries), len(idx.Entries), failures)
	return len(newEntries), nil
}

// MergeShards merges multiple per-package shard tags into the single cache-index manifest.
// Missing shard tags are skipped so partial Stage 1 builds still merge cleanly.
func MergeShards(ctx context.Context, client *oci.Client, opts Options, shardTags []string) (int, error) {
	mainIdx, _ := loadIndexTag(ctx, client, opts.Repo, opts.Registry, "cache-index")
	before := len(mainIdx.Entries)

	mergedShards := 0
	for _, rawTag := range shardTags {
		tag := SanitizeTag(rawTag)
		if tag == "cache-index" {
			continue
		}
		shardIdx, ok := loadIndexTag(ctx, client, opts.Repo, opts.Registry, tag)
		if !ok {
			log.Printf("[nixcache] shard %s not found, skipping", tag)
			continue
		}
		mainIdx.Merge(shardIdx.Entries, shardIdx.GCRoots, shardIdx.PublicKey)
		mergedShards++
		log.Printf("[nixcache] merged shard %s (%d entries)", tag, len(shardIdx.Entries))
	}

	if mergedShards == 0 {
		log.Printf("[nixcache] no shards found to merge")
		return 0, nil
	}

	if err := publishIndexTag(ctx, client, mainIdx, "cache-index"); err != nil {
		return 0, err
	}
	added := len(mainIdx.Entries) - before
	log.Printf("[nixcache] cache-index merged from %d shard(s): +%d net new, %d total", mergedShards, added, len(mainIdx.Entries))
	return added, nil
}
