{
  pkgs,
  go,
  rewind,
}:
let
  # The release bundles the patched guest kernel and matching initrd.
  cli = pkgs.runCommand "rewind" { meta.mainProgram = "rewind"; } ''
    mkdir -p "$out/bin"
    ln -s ${rewind}/bin/rewind "$out/bin/rewind"
  '';
  guest = pkgs.writeShellApplication {
    name = "rewind-exec";
    runtimeInputs = with pkgs; [
      cli
      coreutils
      git
      gnutar
      jq
      gdb
    ];
    runtimeEnv.BUSYBOX = "${pkgs.pkgsStatic.busybox}/bin/busybox";
    text = builtins.readFile ./exec.sh;
  };
  test = pkgs.writeShellApplication {
    name = "rewind-test";
    runtimeInputs = [
      go
      pkgs.gnugrep
      pkgs.coreutils
      pkgs.git
    ];
    text = ''
      export CGO_ENABLED=0
      REWIND_FAILURES=$(realpath -m "''${REWIND_FAILURES:-$(git rev-parse --show-toplevel)/rewind-failures}")
      export REWIND_FAILURES
      while (( $# )); do
        case "$1" in
          --debug) export REWIND_DEBUG=1; shift ;;
          --schedules)
            [[ ''${2:-} =~ ^[1-9][0-9]*$ ]] || { echo "expected --schedules N" >&2; exit 2; }
            export REWIND_SCHEDULES="$2"
            shift 2 ;;
          *) break ;;
        esac
      done
      case "''${1:-}" in
        unit)
          shift
          packages=$(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' ./... |
            grep -Ev '/integration(/android)?$|/hscontrol/servertest(/|$)')
          mapfile -t units <<< "$packages"
          set -- -skip '^(TestPostgres|TestRapid)' "''${units[@]}" "$@"
          ;;
        server)
          shift
          # External clients stay in the native server job.
          set -- -skip '^TestRapid|^TestAPIv2OAuthScopes$|^TestAPIv2/^(TSCLI|Terraform)$' ./hscontrol/servertest/... "$@"
          ;;
      esac
      # GDB needs the symbols Go strips from temporary test binaries.
      exec go test -count=1 -p=2 -timeout=90m -ldflags='-s=false -w=false' -exec ${guest}/bin/rewind-exec "$@"
    '';
  };
  debug = pkgs.writeShellApplication {
    name = "rewind-debug";
    runtimeInputs = with pkgs; [
      cli
      coreutils
      gh
      jq
    ];
    text = builtins.readFile ./debug.sh;
  };
in
{
  rewind-test = test;
  rewind-debug = debug;
  rewind = pkgs.writeShellApplication {
    name = "rewind";
    runtimeInputs = [ pkgs.gdb ];
    text = ''
      case "''${1:-}" in
        test) shift; exec ${test}/bin/rewind-test "$@" ;;
        debug) shift; exec ${debug}/bin/rewind-debug "$@" ;;
        *) exec ${cli}/bin/rewind "$@" ;;
      esac
    '';
  };
}
