{
  description = "nixcache: Fast GHCR-backed Nix binary cache daemon & GitHub Action";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
  let
    systems = [ "x86_64-linux" "aarch64-linux" ];
    forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);
  in {
    packages = forAllSystems (system:
      let pkgs = nixpkgs.legacyPackages.${system};
      in {
        default = pkgs.buildGoModule {
          pname = "nixcache";
          version = "0.1.0";
          src = ./.;
          vendorHash = null;
          subPackages = [ "cmd/nixcache" ];
          meta = {
            description = "Fast GHCR-backed Nix binary cache proxy and delta uploader";
            mainProgram = "nixcache";
          };
        };
      });

    apps = forAllSystems (system: {
      default = {
        type = "app";
        program = "${self.packages.${system}.default}/bin/nixcache";
      };
    });

    nixosModules.default = { config, pkgs, lib, ... }:
      let cfg = config.services.nixcache;
      in {
        options.services.nixcache = {
          enable = lib.mkEnableOption "nixcache GHCR binary cache proxy";
          repo = lib.mkOption {
            type = lib.types.str;
            default = "TDung09122010/nixcache";
            description = "GitHub owner/repo hosting the public GHCR OCI cache.";
          };
          port = lib.mkOption {
            type = lib.types.port;
            default = 37515;
            description = "Port the local proxy listens on.";
          };
          listenAddress = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1";
            description = "Bind address (use 0.0.0.0 to share across LAN).";
          };
          priority = lib.mkOption {
            type = lib.types.int;
            default = 25;
            description = "Nix binary cache priority returned by /nix-cache-info (lower = higher priority).";
          };
          indexTTL = lib.mkOption {
            type = lib.types.int;
            default = 300;
            description = "Index refresh interval in seconds.";
          };
          publicKey = lib.mkOption {
            type = lib.types.str;
            default = "";
            description = "Public signing key for verifying cached paths.";
          };
          requireSignatures = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Keep true (recommended). Setting false disables sig checks globally in Nix.";
          };
          upstreamCaches = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [ "https://cache.nixos.org" ];
            description = "Fallback upstream binary caches.";
          };
        };

        config = lib.mkIf cfg.enable {
          systemd.services.nixcache = {
            description = "Nixcache v2 GHCR proxy";
            wantedBy = [ "multi-user.target" ];
            after = [ "network-online.target" ];
            wants = [ "network-online.target" ];
            environment = {
              NIXCACHE_REPO = cfg.repo;
              NIXCACHE_PORT = toString cfg.port;
              NIXCACHE_LISTEN = cfg.listenAddress;
              NIXCACHE_PRIORITY = toString cfg.priority;
              NIXCACHE_INDEX_TTL = toString cfg.indexTTL;
              NIXCACHE_UPSTREAM = lib.concatStringsSep " " cfg.upstreamCaches;
              NIXCACHE_INDEX_DIR = "/var/cache/nixcache";
            };
            serviceConfig = {
              ExecStart = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/nixcache serve";
              Restart = "on-failure";
              DynamicUser = true;
              CacheDirectory = "nixcache";
              TimeoutStopSec = "10s";
            };
          };

          nix.settings = {
            extra-substituters = [ "http://localhost:${toString cfg.port}" ];
            extra-trusted-substituters = [ "http://localhost:${toString cfg.port}" ];
            extra-trusted-public-keys = lib.mkIf (cfg.publicKey != "") [ cfg.publicKey ];
            require-sigs = lib.mkIf (!cfg.requireSignatures) false;
          };
        };
      };
  };
}
