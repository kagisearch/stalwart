# Kagi build of Stalwart.
#
# Adapted from nixpkgs' pkgs/by-name/st/stalwart_1/package.nix so the two can
# be diffed when nixpkgs updates. Differences from nixpkgs:
# - src is this checkout, not a GitHub release tarball.
# - The feature set is the one our deployments use, not upstream's CI set, so
#   rocksdb, sqlite and foundationdb are not needed.
# - No webui/spam-filter/updateScript passthru, no systemd unit.
#
# The release profile (fat LTO, codegen-units = 1) comes from Cargo.toml.
# jemalloc and AWS-LC are linked from nixpkgs instead of being compiled from
# the copies bundled in tikv-jemalloc-sys and aws-lc-sys.
{
  lib,
  stdenv,
  rustPlatform,

  aws-lc,
  bzip2,
  libgit2,
  pkg-config,
  rust-jemalloc-sys-unprefixed,
  zstd,

  features ? [
    "postgres"
    "s3"
    "redis"
    "nats"
    "enterprise"
  ],

  # true: Cargo.toml's release profile (fat LTO, one codegen unit), as CI and
  # deployments use. false: LTO off and 16 codegen units, so the final link
  # takes minutes instead of most of the build. For local runs only.
  optimize ? true,

  # The commit the boot banner and startup event report (see built_info in
  # crates/common/src/manager/boot.rs). The source copy has no .git, so it is
  # passed in: a flake's `self.rev`, or `self.dirtyRev` ("<rev>-dirty").
  # Changes on every commit, so leave it null where rebuilds should be rare.
  gitRev ? null,
}:
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "stalwart";
  version = (lib.importTOML ../crates/main/Cargo.toml).package.version;

  __structuredAttrs = true;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../.cargo
      ../Cargo.lock
      ../Cargo.toml
      ../crates
      ../resources
    ];
  };

  cargoLock = {
    lockFile = ../Cargo.lock;
    # Git dependencies from [patch.crates-io]. Crates from the same checkout
    # share one hash. librocksdb-sys is never compiled without the rocks
    # feature, but it is in Cargo.lock so it still has to be vendored.
    # Update these when an upstream merge moves one of these revisions.
    outputHashes = {
      # stalwartlabs/hickory-dns, branch stalwart/0.26, commit b58ab83a.
      "hickory-net-0.26.4" = "sha256-qDdgQf7vJqvi2/szlbl2YfG3BDcMf5GMagFZ3yjJA5s=";
      "hickory-proto-0.26.4" = "sha256-qDdgQf7vJqvi2/szlbl2YfG3BDcMf5GMagFZ3yjJA5s=";
      "hickory-resolver-0.26.4" = "sha256-qDdgQf7vJqvi2/szlbl2YfG3BDcMf5GMagFZ3yjJA5s=";
      # stalwartlabs/rxing, branch finder-candidate-cap-0.9.4, commit 5199da7b.
      "rxing-0.9.4" = "sha256-G79rFHf73KT+zDbOc9tfWQJ4X6U89rSTuJAkC7mq+b0=";
      # stalwartlabs/rust-rocksdb, branch stalwart/0.25, commit f6169ca3.
      "librocksdb-sys-0.19.0+11.8.1" = "sha256-tpajsoZiK7SE5uyWeAAx4MOucj7G9SPuuig5eCmIeFY=";
    };
  };

  env =
    # Cargo reads these over [profile.release], so Cargo.toml stays as upstream has it.
    lib.optionalAttrs (!optimize) {
      CARGO_PROFILE_RELEASE_LTO = "off";
      CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "16";
    }
    // lib.optionalAttrs (gitRev != null) {
      STALWART_GIT_COMMIT = lib.removeSuffix "-dirty" gitRev;
    }
    // lib.optionalAttrs (gitRev != null && lib.hasSuffix "-dirty" gitRev) {
      STALWART_GIT_DIRTY = "1";
    }
    // lib.optionalAttrs
      (stdenv.hostPlatform.isLinux && (stdenv.hostPlatform.isAarch64 || stdenv.hostPlatform.isArmv7))
      {
        # Required to fix Stalwart on ARM systems with 16 KB page size.
        JEMALLOC_SYS_WITH_LG_PAGE = 16;
      };

  # for jieba-rs's include-flate proc macro
  depsBuildBuild = [
    pkg-config
    zstd
  ];

  nativeBuildInputs = [
    pkg-config
    rustPlatform.bindgenHook
  ];

  buildInputs = [
    aws-lc
    bzip2
    # crates/common/build.rs uses `built` with its git2 feature for the boot
    # banner's commit hash. buildRustPackage sets LIBGIT2_NO_VENDOR=1, so
    # libgit2-sys needs the system library. The source copy has no .git, so
    # `built` finds nothing and the commit comes from gitRev instead.
    libgit2
    rust-jemalloc-sys-unprefixed
    zstd
  ];

  buildNoDefaultFeatures = true;
  buildFeatures = features;

  cargoBuildFlags = [
    "-p"
    "stalwart"
  ];

  # Upstream's tests live in a private repository; ours are in ../stalwart-tests.
  doCheck = false;

  meta = {
    description = "Secure, modern, all-in-one mail and collaboration server (Kagi fork)";
    homepage = "https://github.com/kagisearch/stalwart";
    license = [
      lib.licenses.agpl3Only
    ]
    ++ lib.optionals (lib.elem "enterprise" features) [ lib.licenses.stalwart ];
    mainProgram = "stalwart";
    platforms = lib.platforms.linux ++ lib.platforms.darwin;
  };
})
