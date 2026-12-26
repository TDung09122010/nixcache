# nixcache

Fast, single-binary Go rewrite of a GHCR-backed Nix binary cache proxy and delta uploader. Zero external Go dependencies (stdlib only).

## Improvements over `nixcache-oci` / `cache-nix-action`

- **Unlimited public GHCR storage & bandwidth** (no 10 GB/repo cap, no 7-day eviction).
- **Configurable `Priority`** via `NIXCACHE_PRIORITY` (default `25`, not hardcoded to `40`).
- **O(1) NAR lookups** via an in-memory `narByBase` hash map built when loading/refreshing the index.
- **Parallel `zstd` compression & immediate cleanup** (falls back to `xz -T0 -1` if `zstd` isn't installed; deletes each temporary `.nar.zst` immediately after upload).
- **Embedded `public_key`** derived automatically from `NIXCACHE_SIGNING_KEY_FILE` and saved into `cache-index.json` (no more 404 on `/public-key`).
- **Token auto-refresh (240s) + retry backoff** on `401`, `429`, `502`, `503`, `504`.
- **Safe `nix.conf` updates** in `action.yml` (appends instead of overwriting `extra-substituters` / `extra-trusted-public-keys`).

## Layout

```text
cmd/nixcache/main.go   CLI: serve | push <paths...> | status | refresh
internal/index/index.go   Thread-safe O(1) index store + disk persistence
internal/oci/client.go    GHCR OCI v2 client + auto token refresh + retry
internal/proxy/server.go  Streaming HTTP proxy (:37515, 64 KB buffer)
internal/sync/delta.go    Signature-based delta filter, signing, zstd upload
flake.nix                 Go package + NixOS module (services.nixcache)
action.yml                Composite GitHub Action (mode: serve / push)
```

## Quick Start

### 1. Build / test locally
```bash
nix build
# or with Go installed:
go build ./cmd/nixcache
```

### 2. Generate signing key (once)
```bash
nix-store --generate-binary-cache-key nixcache-skylake-1 secret.key public.key
```
Save `secret.key` as GitHub secret `NIX_SIGNING_KEY` in your cache repo.

### 3. NixOS Module (`nixcfg`)
```nix
{
  inputs.nixcache.url = "github:TDung09122010/nixcache";

  outputs = { nixpkgs, nixcache, ... }: {
    nixosConfigurations.nixos = nixpkgs.lib.nixosSystem {
      modules = [
        nixcache.nixosModules.default
        {
          services.nixcache = {
            enable = true;
            repo = "TDung09122010/nixcache";
            priority = 25;
            publicKey = "nixcache-skylake-1:<...>";
          };
        }
      ];
    };
  };
}
```

### 4. GitHub Actions usage
```yaml
- uses: TDung09122010/nixcache@main
  with:
    mode: serve
    priority: "25"
    signing-key: ${{ secrets.NIX_SIGNING_KEY }}

- name: Build
  run: |
    OUT=$(nix build --no-link --print-out-paths ".#nixosConfigurations.nixos.config.system.build.toplevel")
    echo "OUT=$OUT" >> "$GITHUB_ENV"

- uses: TDung09122010/nixcache@main
  with:
    mode: push
    paths: ${{ env.OUT }}
    signing-key: ${{ secrets.NIX_SIGNING_KEY }}
```

## Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/nix-cache-info` | GET | Returns `Priority` from `NIXCACHE_PRIORITY` |
| `/public-key` | GET | Embedded public key from `cache-index.json` |
| `/_status` | GET | JSON status (entries, repo, priority, upstream) |
| `/_refresh` | POST | Force immediate index refresh from GHCR |
