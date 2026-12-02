# SPEC §8.1 and §9.5: sandbox builds fetch only the manifest-pinned dependencies.
{ pkgs, zig }:
let
  inherit (pkgs) lib;
  source = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../build.zig
      ../build.zig.zon
      ../src
      ../tests
      ../scripts/fuzz.sh
      ../examples/launchpad.zon
      ../examples/darwin.zon
    ];
  };
  # One fixed-output fetcher per manifest-pinned dependency, generated from
  # build.zig.zon by zon2nix. Regenerate with `just bump-deps` and commit the
  # result with the pin change.
  dependencies = pkgs.callPackage ./zon-deps.nix { };
  package = pkgs.stdenv.mkDerivation {
    pname = "z53";
    version = "0.0.0";
    src = source;
    strictDeps = true;
    nativeBuildInputs = [
      zig
      pkgs.pkg-config
    ];
    buildInputs = [ pkgs.openssl ];
    # The toolchain's setup hook supplies the target, the interpreter, the CPU
    # baseline, and ReleaseSafe. This is the one flag it cannot know.
    zigBuildFlags = [
      "--system"
      "${dependencies}"
    ];
    doInstallCheck = true;
    nativeInstallCheckInputs = [ pkgs.llvmPackages.bintools ];
    installCheckPhase = ''
      runHook preInstallCheck
      test "$(find "$out" -type f)" = "$out/bin/z53"
      status=0
      env -u LD_LIBRARY_PATH -u DYLD_LIBRARY_PATH "$out/bin/z53" -c >stdout 2>stderr || status=$?
      test "$status" -eq 1
      test ! -s stdout
      printf 'z53: usage: z53 [-c path]\n' >expected
      cmp expected stderr
      ${
        if pkgs.stdenv.hostPlatform.isLinux then
          ''
            llvm-readelf -d "$out/bin/z53" >linkage
            grep -F 'libcrypto.so.3' linkage
            grep -F '${lib.getLib pkgs.openssl}/lib' linkage
          ''
        else
          ''
            llvm-objdump --macho --dylibs-used "$out/bin/z53" >linkage
            grep -F '${lib.getLib pkgs.openssl}/lib/libcrypto' linkage
          ''
      }
      runHook postInstallCheck
    '';
    meta = {
      description = "Bounded DNS caching forwarder";
      homepage = "https://github.com/mattrobenolt/z53";
      license = lib.licenses.asl20;
      mainProgram = "z53";
      platforms = [
        "aarch64-linux"
        "x86_64-linux"
        "aarch64-darwin"
      ];
    };
  };
in
{
  inherit package;
  portable = package.overrideAttrs {
    pname = "z53-portable-checks";
    nativeBuildInputs = [
      pkgs.zig_0_17.hook
      pkgs.pkg-config
      pkgs.python3
      pkgs.unixtools.ps
    ];
    doCheck = true;
    postPatch = ''
      substituteInPlace tests/fuzz-gate.sh \
        --replace-fail '#!/usr/bin/env bash' '#!${pkgs.bash}/bin/bash'
      patchShebangs scripts/fuzz.sh
    '';
    # The full runtime/restart suite remains a separate native acceptance gate.
    checkPhase = ''
      runHook preCheck
      command -v ps
      set -o pipefail
      zig build -j2 -Doptimize=ReleaseSafe -Dcpu=baseline --system ${dependencies} -Dunit-filter=TLS test-unit 2>&1 | tee foundation.log
      # testingx succeeds on an empty selection, so pin the promised TLS coverage.
      grep -Fx 'testingx: Running 3 tests...' foundation.log
      zig build -j2 -Doptimize=ReleaseSafe -Dcpu=baseline --system ${dependencies} test-config test-resolver test-wire test-diagnostics test-runtime-unit bench-smoke
      runHook postCheck
    '';
  };
}
