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

          devenv.shells.default = {
            imports = [ ./devenv.nix ];
          };
        };
    };
}
