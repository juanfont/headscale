# callPackage-style, so `.override { buildGoModule = …; }` swaps the Go.
{
  lib,
  buildGoModule,
}:
buildGoModule {
  pname = "headscale";
  # Fixed, like nixpkgs, not the git revision. Not stamped into the binary:
  # its version gates database upgrades, and a snapshot is not a release.
  version = "0.29.8-unstable-2026-12-01";
  # Only what the binaries are built and tested from, so an edit to the docs or
  # the workflows rebuilds neither them nor the VM tests.
  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      (lib.fileset.fileFilter (f: f.hasExt "go") ./.)
      ./go.mod
      ./go.sum
      ./cmd
      ./cmdline
      ./hscontrol/assets
      ./hscontrol/db/schema.sql
    ];
  };

  # Only run unit tests when testing a build
  checkFlags = [ "-short" ];

  # Refresh with `go run ./cmd/vendorhash update`.
  vendorHash = (lib.importJSON ./flakehashes.json).vendor.sri;

  subPackages = [ "cmd/headscale" ];

  meta.mainProgram = "headscale";
}
