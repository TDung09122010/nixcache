package syncdelta

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/TDung09122010/nixcache/internal/oci"
)

type GCOptions struct {
	Repo        string
	Registry    string
	KeepHashes  map[string]bool
	GracePeriod time.Duration
	DryRun      bool
}

func RunGC(ctx context.Context, client *oci.Client, opts GCOptions) (kept int, pruned int, err error) {
	idx, ok := loadIndexTag(ctx, client, opts.Repo, opts.Registry, "cache-index")
	if !ok {
		return 0, 0, fmt.Errorf("cache-index not found on %s/%s", opts.Registry, opts.Repo)
	}

	cutoff := time.Now().UTC().Add(-opts.GracePeriod)
	var toDelete []string

	for hash, entry := range idx.Entries {
		if opts.KeepHashes[hash] {
			kept++
			continue
		}
		if entry.Added != "" {
			if addedAt, parseErr := time.Parse(time.RFC3339, entry.Added); parseErr == nil && addedAt.After(cutoff) {
				kept++
				continue
			}
		}
		pruned++
		toDelete = append(toDelete, hash)
		if opts.DryRun {
			log.Printf("[gc][dry-run] would prune %s-%s (%d bytes, added=%s)", hash, entry.Name, entry.NarSize, entry.Added)
		}
	}

	log.Printf("[gc] summary: kept=%d pruned=%d dry_run=%v grace=%s", kept, pruned, opts.DryRun, opts.GracePeriod)
	if opts.DryRun || pruned == 0 {
		return kept, pruned, nil
	}

	for _, hash := range toDelete {
		delete(idx.Entries, hash)
	}

	newRoots := make([]string, 0, len(opts.KeepHashes))
	for h := range opts.KeepHashes {
		newRoots = append(newRoots, h)
	}
	idx.GCRoots = newRoots
	idx.Generated = time.Now().UTC().Format(time.RFC3339)

	if err := publishIndexTag(ctx, client, idx, "cache-index"); err != nil {
		return kept, pruned, fmt.Errorf("publish pruned cache-index: %w", err)
	}
	return kept, pruned, nil
}
