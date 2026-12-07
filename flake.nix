{
  description = "Development shell for building Stalwart (Kagi fork)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-parts.url = "github:hercules-ci/flake-parts";
  };

  outputs =
    { flake-parts, ... }@inputs:
    let
      # The Rust toolchain builds use, pinned to match the dev shell below.
      # Minimal profile: no rust-analyzer/clippy in the build closure.
      mkRustPlatform =
        pkgs:
        let
          toolchain = (inputs.rust-overlay.lib.mkRustBin { } pkgs).stable."1.98.0".minimal;
        in
        pkgs.makeRustPlatform {
          cargo = toolchain;
          rustc = toolchain;
        };

      # The `enterprise` feature puts Stalwart under the SELv2 licence, which
      # nixpkgs marks unfree. Consumers of the overlay need this predicate too.
      allowStalwart = pkg: (pkg.pname or "") == "stalwart";
    in
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-darwin"
      ];

      flake.overlays.default = final: prev: rec {
        stalwart = final.callPackage ./nix/package.nix {
          rustPlatform = mkRustPlatform final;
        };
        # No LTO: for local dev environments, not deployments.
        stalwart-fast = stalwart.override { optimize = false; };
      };

      perSystem =
        { pkgs, system, ... }:
        let
          stalwart = pkgs.callPackage ./nix/package.nix {
            rustPlatform = mkRustPlatform pkgs;
          };
          stalwart-fast = stalwart.override { optimize = false; };

          # The deployed image reports its commit (fork feature, see built_info
          # in crates/common/src/manager/boot.rs). Only here: a commit
          # changes this derivation, so the other outputs leave it out.
          gitRev = inputs.self.rev or inputs.self.dirtyRev or null;

          # Pinned to match the CI images (Dockerfile / Dockerfile.build).
          rustToolchain = pkgs.rust-bin.stable."1.98.0".default.override {
            extensions = [
              "rust-src"
              "rust-analyzer"
              "clippy"
              "rustfmt"
            ];
          };

          # Feature set of the image Cloud Build deploys to dev and prod
          # (Dockerfile, and the `features` default in nix/package.nix, which
          # kagi-email consumes through overlays.default); keep them in sync.
          kagiFeatures = "postgres s3 redis nats enterprise";

          # Feature set upstream CI builds for the release binaries (ci.yml).
          ciFeatures = "sqlite postgres mysql rocks s3 redis azure nats enterprise";
        in
        {
          _module.args.pkgs = import inputs.nixpkgs {
            inherit system;
            overlays = [ inputs.rust-overlay.overlays.default ];
            config.allowUnfreePredicate = allowStalwart;
          };

          packages = {
            inherit stalwart stalwart-fast;
            default = stalwart;
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            container = pkgs.callPackage ./nix/container.nix {
              stalwart = stalwart.override { inherit gitRev; };
            };
          };

          devShells.default = pkgs.mkShell {
            # The clang wrapper injects -D_FORTIFY_SOURCE, which glibc turns
            # into a #warning at -O0. tikv-jemalloc-sys runs its configure
            # checks with -Werror, so any debug-profile build (cargo check,
            # cargo test) fails with "cannot determine return type of
            # strerror_r" unless fortify is left out of the wrapper flags.
            hardeningDisable = [ "fortify" ];

            nativeBuildInputs = with pkgs; [
              rustToolchain

              # Only the `rocks` feature (librocksdb-sys) needs bindgen, so
              # the Kagi Mail build never touches these; they are here so the
              # CI feature set and the test suite (STORE=RocksDb) build too.
              rustPlatform.bindgenHook
              clang

              # aws-lc-sys, librocksdb-sys, tikv-jemalloc-sys
              cmake
              perl
              gnumake
              pkg-config

              # Same helpers the CI build image installs.
              git
              curl
              jq

              # Optional but useful; used by ci.yml for compile caching.
              sccache
            ];

            buildInputs = with pkgs; [
              openssl
              zstd
              lz4
              bzip2
              zlib
              # FoundationDB is deliberately not included: the crate is built
              # against the 7.4 client API (features = ["fdb-7_4"]) and nixpkgs
              # currently ships 7.3. Install the 7.4 client manually to build
              # with --features foundationdb.
            ];

            env = {
              # Mirrors env from .github/workflows/ci.yml and Dockerfile.build.
              CARGO_TERM_COLOR = "always";
              CARGO_NET_RETRY = "10";
              CARGO_NET_GIT_FETCH_WITH_CLI = "true";

              # Mirrors env from the test workflow upstream shipped before v1.0.
              # The suite now lives in ../stalwart-tests (see FORK.md).
              STORE = "RocksDb";
              RUST_MIN_STACK = "16777216";

              # Feature sets, so scripts and aliases can reuse them.
              STALWART_KAGI_FEATURES = kagiFeatures;
              STALWART_CI_FEATURES = ciFeatures;
            };

            shellHook = ''
              echo "Stalwart dev shell — $(rustc --version)"
              echo "Kagi Mail build:  cargo build --release -p stalwart --no-default-features --features \"${kagiFeatures}\""
              echo "CI build:         cargo build --release -p stalwart --no-default-features --features \"${ciFeatures}\""
              echo "Tests:            cd ../stalwart-tests/integration && cargo test -p tests <group> (needs Docker)"
            '';
          };
        };
    };
}
