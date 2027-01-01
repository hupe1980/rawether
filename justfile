# rawether — development task runner (https://just.systems). `just ci` mirrors CI.

msrv := "1.88"

default:
    @just --list --unsorted

# Every local quality gate, in order; stops at the first failure.
ci: fmt-check lint test doc deny msrv package planning-paths workflows

# `ci` plus the kernel suite on a veth pair in a Linux container.
ci-all: ci veth-docker

fmt:
    cargo fmt --all

fmt-check:
    @echo "==> gate: fmt-check"
    cargo fmt --all --check

# Clippy on the host and on the other backends (cross-checked); the fuzz targets still build.
lint:
    @echo "==> gate: lint"
    cargo clippy --all-targets -- -D warnings
    cargo clippy --all-targets --target aarch64-unknown-linux-gnu -- -D warnings
    cargo clippy --all-targets --target aarch64-apple-darwin -- -D warnings
    cargo clippy --target x86_64-pc-windows-gnu -- -D warnings
    cargo clippy --all-targets --target x86_64-unknown-freebsd -- -D warnings
    cargo clippy --all-targets --target i686-unknown-linux-gnu -- -D warnings
    cargo clippy --all-targets --target x86_64-unknown-linux-musl -- -D warnings
    cargo clippy --all-targets --target aarch64-unknown-linux-musl -- -D warnings
    RUSTFLAGS='--cfg fuzzing' cargo check --manifest-path fuzz/Cargo.toml --bins --target-dir fuzz/target/check

test:
    @echo "==> gate: test"
    cargo test

doc:
    @echo "==> gate: doc"
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --target aarch64-unknown-linux-gnu
    test -f target/aarch64-unknown-linux-gnu/doc/rawether/threat_model/index.html
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --target x86_64-unknown-freebsd

deny:
    @echo "==> gate: deny"
    cargo deny check
    cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml check advisories licenses sources
    cargo deny --manifest-path bench/Cargo.toml --config deny.toml check advisories licenses sources

msrv:
    @echo "==> gate: msrv"
    cargo +{{msrv}} check --all-targets

# The published package builds from what it ships, and ships the threat model.
package:
    @echo "==> gate: package"
    cargo package --allow-dirty --list | grep -qx THREAT_MODEL.md || { echo "THREAT_MODEL.md is not in the package" >&2; exit 1; }
    ! cargo package --allow-dirty --list | grep -E '^(specs|\.specify|\.claude|concepts)/'
    cargo publish --dry-run --allow-dirty

# The website: internal links resolve, external ones are reported, and it builds.
site:
    @echo "==> gate: site"
    cd site && zola check && zola build
    just llms

# `llms.txt` lists every documentation page with its current description.
llms:
    #!/usr/bin/env bash
    set -euo pipefail
    status=0
    for page in site/content/docs/[a-z]*.md; do
        slug=$(basename "$page" .md)
        description=$(sed -n 's/^description = "\(.*\)"$/\1/p' "$page" | head -1)
        grep -qF "/docs/$slug/): $description" site/static/llms.txt \
            || { echo "site/static/llms.txt: docs/$slug is missing or its description differs" >&2; status=1; }
    done
    exit $status

# The pure modules under Miri (system calls are skipped), with the host's backend and Linux's.
miri:
    cargo +nightly miri test --lib
    cargo +nightly miri test --lib --target x86_64-unknown-linux-gnu

# Every fuzz target for `secs` seconds (cargo-fuzz, nightly).
fuzz secs="60":
    cd fuzz && for t in $(cargo +nightly fuzz list); do cargo +nightly fuzz run "$t" -- -max_total_time={{secs}}; done

# The kernel suite on a veth pair, natively (Linux, sudo) or in Docker.
veth:
    scripts/veth-test.sh

veth-docker:
    scripts/veth-test.sh --docker

# The kernel suite on Linux 5.4, 5.15, 6.6 and the newest, each booted in QEMU (needs Docker too).
kernels:
    scripts/kernel-test.sh

# Filters against the Linux kernel's own checker and interpreter (any Linux; part of `cargo test`).
bpf-kernel:
    cargo test --test bpf_kernel

# The BPF suite on a feth pair (macOS, sudo) or an epair (FreeBSD, root).
bpf:
    scripts/bpf-test.sh

# The published tree never cites the local planning documents or their identifiers.
planning-paths:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: planning-paths"
    published=(src examples tests fuzz/fuzz_targets fuzz/Cargo.toml bench/src bench/Cargo.toml scripts site/content site/templates site/static/llms.txt site/zola.toml Cargo.toml deny.toml README.md SECURITY.md THREAT_MODEL.md CHANGELOG.md .github)
    if grep -rnIiE '(concepts|specs|\.specify)[/]|\b(spec|record) [0-9]{3}\b|\b(FR|SC|SR)-[0-9]{3}\b|\bconstitution\b' "${published[@]}"; then
        echo "planning documents cited in the published tree" >&2; exit 1
    fi

# Every action pinned to a full commit SHA with its version as a comment; read-only tokens.
workflows:
    #!/usr/bin/env bash
    set -euo pipefail
    echo "==> gate: workflows"
    status=0
    wf=(.github/workflows/*.yml)
    if grep -nE '^\s*(- )?uses:' "${wf[@]}" | grep -vE 'uses: [^@ ]+@[0-9a-f]{40} # v[0-9]'; then
        echo "actions not pinned to a full SHA with a version comment" >&2; status=1
    fi
    for f in "${wf[@]}"; do
        grep -A1 -xE 'permissions:' "$f" | grep -qxE '  contents: read' || { echo "$f: no top-level read-only token" >&2; status=1; }
    done
    if grep -nE 'pull_request_target|workflow_run' "${wf[@]}"; then echo "privileged trigger" >&2; status=1; fi
    if grep -nE '\$\{\{ *github\.(event\.|head_ref)' "${wf[@]}"; then echo "untrusted context in an expression" >&2; status=1; fi
    exit $status
