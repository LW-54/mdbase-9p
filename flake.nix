{
  description = "mdbase-9p - 9P2000.L virtual filesystem client for mdbase-connect collections";

  inputs = {
    devenv-root = {
      url = "file+file:///dev/null";
      flake = false;
    };
    nixpkgs.url = "github:cachix/devenv-nixpkgs/rolling";
    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";
    devenv.url = "github:cachix/devenv";
    nix2container.url = "github:nlewo/nix2container";
    nix2container.inputs.nixpkgs.follows = "nixpkgs";
    mk-shell-bin.url = "github:rrbutani/nix-mk-shell-bin";
    # Required to resolve languages.rust.channel
    rust-overlay.url = "github:oxalica/rust-overlay";
    rust-overlay.inputs.nixpkgs.follows = "nixpkgs";
  };

  nixConfig = {
    extra-trusted-public-keys = "devenv.cachix.org-1:w1cLUi8dv3hnoSPGAuibQv+f9TZLr6cv/Hm9XgU50cw=";
    extra-substituters = "https://devenv.cachix.org";
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.devenv.flakeModule ];

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem =
        {
          self',
          pkgs,
          ...
        }:
        let
          rustBin = inputs.rust-overlay.lib.mkRustBin { } pkgs;
          rustToolchain = rustBin.stable.latest.minimal;
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rustToolchain;
            rustc = rustToolchain;
          };
        in
        {
          packages.mdbase-9p = rustPlatform.buildRustPackage {
            pname = "mdbase-9p";
            version = "0.1.0";

            src = pkgs.lib.cleanSourceWith {
              src = pkgs.lib.cleanSource ./.;
              filter =
                path: _type:
                let
                  baseName = baseNameOf (toString path);
                in
                baseName != "target" && baseName != ".devenv" && baseName != ".direnv";
            };

            cargoLock = {
              lockFile = ./Cargo.lock;
              outputHashes = {
                "mdbn-wire-0.0.0" = "sha256-rAICEt5THfbrTTRr95W18kUKyUZbMtfyJMiVaJ3Lj+w=";
              };
            };

            cargoBuildFlags = [
              "-p"
              "mdbase-9p"
            ];
            cargoTestFlags = [ "--workspace" ];

            __darwinAllowLocalNetworking = true;

            meta = {
              description = "9P2000.L virtual filesystem client for mdbase-connect collections";
              homepage = "https://github.com/LW-54/mdbase-9p";
              license = pkgs.lib.licenses.mit;
              mainProgram = "mdbase-9p";
            };
          };

          packages.default = self'.packages.mdbase-9p;

          apps.mdbase-9p = {
            type = "app";
            program = pkgs.lib.getExe self'.packages.mdbase-9p;
          };

          apps.default = self'.apps.mdbase-9p;

          devShells.test =
            let
              mdbaseMount = pkgs.writeShellApplication {
                name = "mdbase-mount";
                runtimeInputs = [
                  self'.packages.mdbase-9p
                  pkgs.coreutils
                  pkgs.jq
                  pkgs.util-linux
                ];
                text = ''
                  set -euo pipefail
                  extra_args=()
                  while [ "$#" -gt 0 ]; do
                    case "$1" in
                      --init-9p)
                        extra_args+=(--init-9p)
                        shift
                        ;;
                      --namespace)
                        if [ "$#" -lt 2 ]; then
                          echo "mdbase-mount: --namespace requires a path" >&2
                          exit 2
                        fi
                        extra_args+=(--namespace "$2")
                        shift 2
                        ;;
                      --srv)
                        if [ "$#" -lt 2 ]; then
                          echo "mdbase-mount: --srv requires <name>=<addr>" >&2
                          exit 2
                        fi
                        extra_args+=(--srv "$2")
                        shift 2
                        ;;
                      *)
                        break
                        ;;
                    esac
                  done
                  target="''${1:-}"
                  if [[ "$target" == --* ]] && [ "$target" != "--mock" ]; then
                    echo "Unexpected flag '$target' as collection target (pass collection alias without '--', e.g. 'mdbase-mount --init-9p notes')." >&2
                    echo "Usage: mdbase-mount [--init-9p] [--namespace FILE] [--srv MOUNT=ADDR] [alias|--mock] [dir]" >&2
                    exit 2
                  fi
                  mnt="''${2:-/tmp/mdbase-mnt}"
                  user_tag="''${USER:-user}"
                  sock="/tmp/mdbase-9p-''${user_tag}.sock"
                  log="/tmp/mdbase-9p-''${user_tag}.log"
                  pidfile="/tmp/mdbase-9p-''${user_tag}.pid"

                  if mountpoint -q "$mnt" 2>/dev/null; then
                    echo "Unmounting existing mount at $mnt ..."
                    sudo umount "$mnt"
                  fi
                  if [ -f "$pidfile" ]; then
                    old_pid="$(cat "$pidfile" 2>/dev/null || true)"
                    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
                      echo "Stopping previous mdbase-9p (pid $old_pid) ..."
                      kill "$old_pid" 2>/dev/null || true
                      sleep 0.3
                    fi
                    rm -f "$pidfile"
                  fi
                  rm -f "$sock"
                  mkdir -p "$mnt"

                  serve_args=(serve)
                  if [ "$target" = "--mock" ]; then
                    serve_args+=(--mock)
                  elif [ -n "$target" ]; then
                    serve_args+=("$target")
                  fi
                  if [ "''${#extra_args[@]}" -gt 0 ]; then
                    serve_args+=("''${extra_args[@]}")
                  fi
                  serve_args+=(--unix "$sock")

                  echo "Starting: mdbase-9p ''${serve_args[*]}"
                  RUST_LOG="''${RUST_LOG:-info}" nohup mdbase-9p "''${serve_args[@]}" >"$log" 2>&1 &
                  srv_pid=$!
                  echo "$srv_pid" >"$pidfile"

                  printed_lines=0
                  for _ in $(seq 1 240); do
                    if [ -f "$log" ]; then
                      total_lines="$(wc -l <"$log" 2>/dev/null || echo 0)"
                      if [ "$total_lines" -gt "$printed_lines" ]; then
                        tail -n +"$((printed_lines + 1))" "$log"
                        printed_lines="$total_lines"
                      fi
                    fi
                    if [ -S "$sock" ]; then
                      break
                    fi
                    if ! kill -0 "$srv_pid" 2>/dev/null; then
                      echo "mdbase-9p exited before socket became ready. Log ($log):" >&2
                      cat "$log" >&2
                      rm -f "$pidfile"
                      exit 1
                    fi
                    sleep 0.25
                  done

                  if [ ! -S "$sock" ]; then
                    echo "Timed out waiting for $sock. Log ($log):" >&2
                    cat "$log" >&2
                    kill "$srv_pid" 2>/dev/null || true
                    rm -f "$pidfile"
                    exit 1
                  fi

                  echo "Mounting 9P2000.L filesystem at $mnt (cache=none) ..."
                  sudo mount -t 9p -o "version=9p2000.L,trans=unix,cache=none" "$sock" "$mnt"

                  echo ""
                  echo "Mounted $mnt (pid $srv_pid, log $log)"
                  if [ -f "$mnt/n/mdbase/status" ]; then
                    echo "Status:"
                    jq . "$mnt/n/mdbase/status" || cat "$mnt/n/mdbase/status"
                  fi
                  echo ""
                  echo "Next:"
                  echo "  yazi $mnt           # browse /raw, /inline, /q, /views, /n/mdbase, /srv"
                  echo "  yazi $mnt/inline    # edit body-only notes with live <{ ... }> CEL spans"
                  echo "  cat $mnt/ns         # view active Plan 9 mount table (write to $mnt/ctl)"
                  echo "  mdbase-events       # stream live /.fs/events changes"
                  echo "  mdbase-status       # inspect /ns and /n/mdbase/{status,errors,rejected,holds}"
                  echo "  mdbase-logs         # tail live sync logs"
                  echo "  mdbase-umount       # unmount and stop mdbase-9p"
                '';
              };

              mdbaseUmount = pkgs.writeShellApplication {
                name = "mdbase-umount";
                runtimeInputs = [
                  pkgs.coreutils
                  pkgs.util-linux
                ];
                text = ''
                  set -euo pipefail
                  mnt="''${1:-/tmp/mdbase-mnt}"
                  user_tag="''${USER:-user}"
                  sock="/tmp/mdbase-9p-''${user_tag}.sock"
                  pidfile="/tmp/mdbase-9p-''${user_tag}.pid"

                  if mountpoint -q "$mnt" 2>/dev/null; then
                    echo "Unmounting $mnt ..."
                    sudo umount "$mnt"
                  else
                    echo "$mnt is not mounted."
                  fi

                  if [ -f "$pidfile" ]; then
                    pid="$(cat "$pidfile" 2>/dev/null || true)"
                    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                      echo "Stopping mdbase-9p (pid $pid) ..."
                      kill "$pid" 2>/dev/null || true
                    fi
                    rm -f "$pidfile"
                  fi
                  rm -f "$sock"
                '';
              };

              mdbaseStatus = pkgs.writeShellApplication {
                name = "mdbase-status";
                runtimeInputs = [
                  pkgs.coreutils
                  pkgs.jq
                ];
                text = ''
                  set -euo pipefail
                  mnt="''${1:-/tmp/mdbase-mnt}"
                  if [ ! -f "$mnt/ns" ] && [ ! -f "$mnt/n/mdbase/status" ]; then
                    echo "Not mounted at $mnt (missing $mnt/ns and $mnt/n/mdbase/status). Run: mdbase-mount [--init-9p] [collection]" >&2
                    exit 1
                  fi
                  if [ -f "$mnt/ns" ]; then
                    echo "=== $mnt/ns ==="
                    cat "$mnt/ns"
                    echo ""
                  fi
                  if [ -f "$mnt/n/mdbase/status" ]; then
                    echo "=== $mnt/n/mdbase/status ==="
                    jq . "$mnt/n/mdbase/status" || cat "$mnt/n/mdbase/status"
                    echo ""
                    echo "=== $mnt/n/mdbase/errors ==="
                    if [ -s "$mnt/n/mdbase/errors" ]; then
                      cat "$mnt/n/mdbase/errors"
                    else
                      echo "(no errors)"
                    fi
                    if [ -d "$mnt/n/mdbase/rejected" ] && [ -n "$(ls -A "$mnt/n/mdbase/rejected" 2>/dev/null)" ]; then
                      echo ""
                      echo "=== $mnt/n/mdbase/rejected ==="
                      ls -la "$mnt/n/mdbase/rejected"
                    fi
                    if [ -d "$mnt/n/mdbase/holds" ] && [ -n "$(ls -A "$mnt/n/mdbase/holds" 2>/dev/null)" ]; then
                      echo ""
                      echo "=== $mnt/n/mdbase/holds ==="
                      ls -la "$mnt/n/mdbase/holds"
                    fi
                  else
                    echo "(note: /n/mdbase is not mounted in current namespace)"
                  fi
                '';
              };

              mdbaseLogs = pkgs.writeShellApplication {
                name = "mdbase-logs";
                runtimeInputs = [ pkgs.coreutils ];
                text = ''
                  set -euo pipefail
                  user_tag="''${USER:-user}"
                  log="/tmp/mdbase-9p-''${user_tag}.log"
                  if [ ! -f "$log" ]; then
                    echo "No log file at $log yet. Start with: mdbase-mount [collection]" >&2
                    exit 1
                  fi
                  exec tail -n 50 -f "$log"
                '';
              };

              mdbaseEvents = pkgs.writeShellApplication {
                name = "mdbase-events";
                runtimeInputs = [ pkgs.coreutils ];
                text = ''
                  set -euo pipefail
                  mnt="''${1:-/tmp/mdbase-mnt}"
                  if [ ! -e "$mnt/.fs/events" ]; then
                    echo "Not mounted at $mnt (missing $mnt/.fs/events). Run: mdbase-mount [collection]" >&2
                    exit 1
                  fi
                  exec cat "$mnt/.fs/events"
                '';
              };
            in
            pkgs.mkShellNoCC {
              name = "mdbase-9p-test";
              packages = [
                self'.packages.mdbase-9p
                pkgs.yazi
                pkgs.jq
                pkgs.ripgrep
                pkgs.fd
                pkgs.file
                mdbaseMount
                mdbaseUmount
                mdbaseStatus
                mdbaseLogs
                mdbaseEvents
              ];
              shellHook = ''
                cat <<'EOF'
mdbase-9p test shell ready (includes mdbase-9p, yazi, jq, rg, fd).

Quick start:
  mdbase-9p collections                                # list connected collections
  mdbase-9p init [alias|--mock]                        # seed starter _9p/* Plan 9 files
  mdbase-mount [--init-9p] [alias|--mock] [dir]        # serve + mount 9P (default: /tmp/mdbase-mnt)
  yazi /tmp/mdbase-mnt                                 # browse /raw, /inline, /q, /views, /n/mdbase, /srv
  yazi /tmp/mdbase-mnt/inline                          # edit body-only notes with <{ ... }> CEL spans
  cat /tmp/mdbase-mnt/ns                               # inspect active Plan 9 mounts
  mdbase-events                                        # stream live /.fs/events 9p-dotfs changes
  mdbase-status                                        # inspect /ns and /n/mdbase/{status,errors,rejected,holds}
  mdbase-logs                                          # watch live sync logs
  mdbase-umount                                        # unmount and stop mdbase-9p
EOF
              '';
            };

          devenv.shells.default = {
            imports = [ ./devenv.nix ];
          };
        };
    };
}
