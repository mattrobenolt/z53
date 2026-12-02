{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    flake-parts.url = "github:hercules-ci/flake-parts";
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # The Zig toolchain, selected by build.zig.zon: the compiler, zls,
    # ziglint, and zigdoc.
    baskingspot = {
      url = "github:baskingspot/nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    zon2nix = {
      url = "github:jcollie/zon2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{
      flake-parts,
      nixpkgs,
      baskingspot,
      self,
      ...
    }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      flake = {
        nixosModules.default = import ./nix/modules/nixos.nix { inherit self; };
        darwinModules.default = import ./nix/modules/darwin.nix { inherit self; };
      };

      perSystem =
        {
          system,
          inputs',
          ...
        }:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ baskingspot.overlays.default ];
          };
          # One declaration for the shell and the package: the floor in
          # build.zig.zon picks the release line, and the newest patch in it
          # is the compiler.
          toolchain = pkgs.zig-bin.fromBuildZon ./build.zig.zon;
          build = import ./nix/package.nix {
            inherit pkgs;
            zig = toolchain.zig;
          };
        in
        {
          packages.z53 = build.package;
          packages.default = build.package;
          # Regeneration tool for nix/zon-deps.nix. Never a build input: the
          # package build consumes only the committed generated file.
          packages.zon2nix = inputs'.zon2nix.packages.zon2nix;
          formatter = pkgs.nixfmt-tree;
          checks = {
            package = build.package;
            portable = build.portable;
            modules = import ./nix/tests/modules.nix { inherit inputs self pkgs; };
            style = import ./nix/tests/style.nix {
              inherit pkgs;
              inherit (toolchain) zig ziglint;
            };
          };
          devShells.default = pkgs.mkShell {
            packages =
              with pkgs;
              [
                toolchain.complete
                openssl
                pkg-config
                just
                dig
                nixfmt
                goperf
                python3
                unixtools.ps
                actionlint
                zizmor
                pinact
                llvmPackages.bintools
              ]
              ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
                pkgs.perf
                pkgs.strace
                pkgs.dnsperf
                pkgs.coredns
                pkgs.util-linux
              ]
              ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [ pkgs.logrotate ];
          };
        };
    };
}
