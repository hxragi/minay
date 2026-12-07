{
  description = "minay — minimal DoH & TLS-probed hosts updater for OpenWrt";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };

      rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
      aarch64Cc = pkgs.pkgsCross.aarch64-multiplatform-musl.stdenv.cc;
      aarch64CcBin = "${aarch64Cc}/bin/${aarch64Cc.targetPrefix}cc";

      checkApp = pkgs.writeShellApplication {
        name = "check";
        runtimeInputs = [
          rustToolchain
          pkgs.stdenv.cc
        ];
        text = ''
          cargo fmt --check
          cargo clippy --all-targets -- -D warnings
          cargo test
        '';
      };

      buildRouterApp = pkgs.writeShellApplication {
        name = "build-router";
        runtimeInputs = [
          rustToolchain
          pkgs.stdenv.cc
          aarch64Cc
        ];
        text = ''
          export CC_aarch64_unknown_linux_musl="${aarch64CcBin}"
          export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${aarch64CcBin}"
          cargo build --release --target aarch64-unknown-linux-musl
          ls -lh target/aarch64-unknown-linux-musl/release/minay
        '';
      };
    in
    {
      apps.${system} = {
        check = {
          type = "app";
          program = "${checkApp}/bin/check";
        };
        build-router = {
          type = "app";
          program = "${buildRouterApp}/bin/build-router";
        };
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = [
          rustToolchain
          pkgs.rust-analyzer
          pkgs.stdenv.cc
          aarch64Cc
        ];

        env = {
          RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
          HOST_CC = "${pkgs.stdenv.cc}/bin/cc";
          CC_x86_64_unknown_linux_gnu = "${pkgs.stdenv.cc}/bin/cc";
          CC_aarch64_unknown_linux_musl = aarch64CcBin;
          CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER = aarch64CcBin;
        };
      };
    };
}
