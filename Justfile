set minimum-version := "1.55.0"
set default-list
set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

# Build the resolver and install zig-out/bin/z53.
[group('build')]
build:
    zig build

# Run the resolver from source against a configuration file.
[group('build')]
run config="examples/poc.zon":
    zig build run -- -c "{{ config }}"

# Run every test suite: portable tests, the native socket suite, and the
# benchmark smoke run. Uses the reference ReleaseSafe and baseline CPU flags.
[group('test')]
test: test-portable test-runtime

# Run the portable suites: dependency APIs, startup, host trust, and
# integration-test compilation. This is the subset the Nix sandbox checks.
[group('test')]
test-portable:
    zig build test-unit check test-compile -Doptimize=ReleaseSafe -Dcpu=baseline

# Run the native socket suite for this platform.
[group('test')]
test-runtime:
    zig build test-runtime -Doptimize=ReleaseSafe -Dcpu=baseline

# Fuzz both wire targets. The script validates the iteration count and
# retains crash evidence under .tmp/fuzz/ on failure.
[group('test')]
fuzz iterations="20000":
    bash scripts/fuzz.sh "{{ iterations }}"

# Run one benchmark mode: baseline, wire, route, index, cache, churn,
# profile, or layout. Benchmarks always build ReleaseSafe.
[group('bench')]
bench mode="baseline":
    zig build bench -- {{ mode }}

# Install the ReleaseSafe benchmark binary for perf and disassembly work.
[group('bench')]
bench-build:
    zig build bench-build

# Format Zig and Nix sources in place.
[group('check')]
fmt:
    zig fmt build.zig build.zig.zon src tests
    nix fmt

# Verify formatting without writing.
[group('check')]
fmt-check:
    zig fmt --check build.zig build.zig.zon src tests
    nixfmt --check flake.nix nix/*.nix nix/modules/*.nix nix/tests/*.nix

# Run both ziglint entry points.
[group('check')]
lint:
    ziglint
    ziglint build.zig src tests

# Run the full Nix gate: package, portable tests, modules, and style checks.
[group('check')]
check:
    nix flake check --no-write-lock-file

# Fetch every manifest dependency into the zig global cache: direct,
# transitive, and lazy, including the test-only ones. CI runs this once per
# job, with retries, before the non-sandbox steps; those builds then resolve
# every package from the cache and cannot meet a runner's transient DNS
# failure. A warm cache also serves a fresh local clone.
[group('deps')]
fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    for attempt in 1 2 3; do
        if zig build --fetch=all; then
            exit 0
        fi
        if [[ $attempt -lt 3 ]]; then
            echo "fetch: attempt $attempt failed, retrying in 10 seconds" >&2
            sleep 10
        fi
    done
    echo 'fetch: three attempts failed' >&2
    exit 1

# Refresh the baskingspot pins: the release tags in build.zig.zon and the
# per-dependency fetchers in nix/zon-deps.nix. Edit the three version values
# below to move to a new release, then run this recipe.
# Requires network access: zon2nix downloads every dependency to compute its
# Nix hash. Safe to rerun.
[doc('Refresh the tls, stdx, and testingx pins across build.zig.zon and nix/zon-deps.nix.')]
[group('deps')]
bump-deps:
    #!/usr/bin/env bash
    set -euo pipefail
    tls_version=v0.12.0
    stdx_version=v0.11.0
    testingx_version=v0.7.0
    zig fetch --save "https://baskingspot.dev/tls/$tls_version.tar.gz"
    zig fetch --save "https://baskingspot.dev/stdx/$stdx_version.tar.gz"
    zig fetch --save "https://baskingspot.dev/testingx/$testingx_version.tar.gz"
    nix run .#zon2nix -- --17 --nix=nix/zon-deps.nix build.zig.zon
    nix build .#z53
