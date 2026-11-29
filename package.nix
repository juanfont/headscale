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
  src = lib.cleanSource ./.;

  # Only run unit tests when testing a build
  checkFlags = [ "-short" ];

  # Refresh with `go run ./cmd/vendorhash update`.
  vendorHash = (lib.importJSON ./flakehashes.json).vendor.sri;

  subPackages = [ "cmd/headscale" ];

  meta.mainProgram = "headscale";
}
