# Colossus

A developer-workspace cleanup tool: a Rust CLI with a portable Codex/Claude skill. The product goal is to reclaim storage through reviewed, explicitly approved cleanup with verifiable results. Version 0.9.0 adds restricted [approved exact-file deletion](skills/colossus/references/approved-cleanup.md) alongside the read-only audit.

**Status:** v0.9.0 includes approved exact-file deletion on main. Windows compilation, 17 refusal tests, lint and one explicitly approved synthetic deletion/preservation/space-observation test pass. This remains an experimental development build, not broad workspace cleanup support. Published audit validation remains Milestone 8. Audit candidates are never deletion authorization. No file is declared proven disposable. The Rust CLI rejects Linux and macOS scanning; the optional Python metadata survey has separate platform limits below. See [current milestone validation](docs/MILESTONE-8.md), [historical Phase 1 validation](docs/VALIDATION.md), and [limitations](docs/ARCHITECTURE.md) before relying on a report.

## Build and use

With Rust 1.88 or newer and a compatible Windows linker (the declared minimum is checked in hosted CI):

```powershell
cargo build --release --locked
.\target\release\colossus.exe audit --root C:\dev\example --format text
.\target\release\colossus.exe audit --root C:\dev\example --root D:\dev\other --format json --output C:\audit-reports\new-audit.json
.\target\release\colossus.exe audit --root C:\dev\example --provenance --format json
.\target\release\colossus.exe audit --root C:\dev\example --hash-file C:\dev\example\export-a.zip --hash-file C:\dev\example\export-b.zip --max-content-bytes 67108864
```

The output parent must already exist outside the scan roots. Existing output files are never overwritten. Without `--output`, reports go to stdout; do not redirect stdout into a scanned root. Standard shell redirection is outside the CLI's protection boundary. A failed write can leave a partial **new** report; the command reports failure and never deletes it automatically.

Options: `--max-entries N` (default 1,000,000), `--max-depth N` (default 128, maximum 256), `--deadline-ms N`, `--quiet`, `--format text|json`. Ctrl-C requests a partial report. Traversal has one worker; progress is printed to stderr every 1,000 entries. Blocking filesystem calls cannot be forcibly cancelled. Exit status: 0 = complete within stated inventory limits; 2 = incomplete; 130 = cancelled; 1 = error. Missing Git index information makes a repository audit incomplete. Invalid, missing or non-directory roots also produce an incomplete report with an explicit invalid_root issue and exit 2, even when no root could be scanned; an empty report is not successful partial coverage. Exit 1 covers argument, platform and report-write errors.

The scanner does not install packages, run build scripts, invoke Git, access the network or send telemetry. Repository configuration and README instructions are never executed. The build itself downloads normal Cargo dependencies when not cached.

`--provenance` reads bounded Cargo/npm manifests and optional `colossus.artifacts.json` claim files. It reports project context, declared local/workspace dependencies, shared identities, conflicting owners and retention holds. `--hash-file` reads only exact selected inventoried files. Additional content reads are bounded to 64 MiB total by default, 1 MiB per manifest/record, and 32 MiB per selected file. Git metadata retains its separate 16 MiB per-file cap. Claims, checksums and equal hashes never authorize cleanup. See [evidence semantics and record format](docs/PROVENANCE.md).

## Skill

The same [skill folder](skills/colossus/SKILL.md) works with Codex and Claude Code. Copy it to the appropriate personal skill directory (`~/.codex/skills/colossus` or `~/.claude/skills/colossus`) after building and placing the executable on PATH. The project does not alter agent configuration or install itself automatically.

## Reports and tests

- [Current JSON schema](schemas/report-v1.7.schema.json) and [untrusted artifact-record schema](schemas/artifact-records-v1.schema.json). The original [v1.0 report schema](schemas/report-v1.schema.json) remains for historical reports.
- [Architecture and security boundaries](docs/ARCHITECTURE.md).
- [Validation and performance](docs/VALIDATION.md).
- [Research and roadmap](docs/ROADMAP.md).

```powershell
cargo test --locked
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
python scripts/benchmark.py --binary target/release/colossus.exe --output work/benchmark.json
```

Tests create synthetic disposable directories; they never use private projects. Fixture directories are retained in the OS temporary directory for inspection. Benchmarks and reports belong in ignored `work/`, `reports/` or a user-selected external location. No database is used.

Public source is available for inspection. No redistribution license has been selected yet; publication alone does not grant an open-source license. No competitor implementation code is included.

## Milestone 3

Optional provenance collection now fingerprints observed evidence sources and compares local revision claims and dependency targets with bounded observations. Matching local values remain unauthenticated consistency evidence. See [Milestone 3 validation](docs/MILESTONE-3.md) and [comparison semantics](docs/CORROBORATION.md). These audit features remain read-only; the separate approved cleanup command can delete exact approved files.

## Milestone 4

Cargo path dependencies now retain declared package names and version requirements and compare them with target manifests. Explicitly selected offline in-toto statements can be compared with selected file hashes. Neither capability verifies build execution or authenticated provenance. See [statement format and limits](docs/STATEMENTS.md) and [Milestone 4 validation](docs/MILESTONE-4.md).

```powershell
.\target\release\colossus.exe audit --root C:\dev\example --statement-file C:\dev\example\statement.json --hash-file C:\dev\example\build\output.bin --format json
```

## Milestone 5

Offline DSSE/Ed25519 verification accepts only explicitly supplied public keys. Signature status is separate from subject-digest agreement and build claims. No key is trusted by default. See [trust policy and supported envelopes](docs/AUTHENTICATION.md) and [Milestone 5 validation](docs/MILESTONE-5.md).

```powershell
.\target\release\colossus.exe audit --root C:\dev\example --statement-file C:\dev\example\envelope.json --hash-file C:\dev\example\build\output.bin --trusted-key release=PUBLIC_KEY_HEX --format json
```

Replace `PUBLIC_KEY_HEX` with the independently approved 64-character Ed25519 public key. This option does not install or persist trust configuration.

## Milestone 6

With `--provenance`, bounded adjacent Cargo.lock v3/v4 observations compare explicit package versions and declared local dependency targets with source-less lock entries. No resolver or build is run. See [lockfile scope and limits](docs/LOCKFILES.md) and [Milestone 6 validation](docs/MILESTONE-6.md).

## Milestone 7

Select a shared lockfile explicitly with `--provenance --cargo-lockfile C:\dev\workspace\member\Cargo.toml C:\dev\workspace\Cargo.lock`. Both files must be inventoried in authorized roots. Repeat the pair for additional members. These caller-selected associations do not verify Cargo workspace membership or resolver behavior. See [selection rules](docs/LOCKFILES.md) and [Milestone 7 validation](docs/MILESTONE-7.md).

## Milestone 8

Explicit Cargo lockfile selections now receive a separate check against observed literal workspace declarations. Exclusions, conflicting package.workspace paths and nested workspace declarations remain visible independently of lockfile version agreement. See [workspace declaration semantics](docs/WORKSPACES.md) and [Milestone 8 validation](docs/MILESTONE-8.md).

## Portable project storage survey

The skill bundles a read-only Python 3.10+ [resumable metadata survey](skills/colossus/references/portable-survey.md) for Windows, macOS and Linux. It adds disjoint allocation summaries, coverage gaps and before/after accounting without changing the Rust report schema or adding deletion operations. Run its synthetic tests with `python -m unittest discover -s tests -p test_portable_survey.py -v`. Hosted CI exercises synthetic survey fixtures on Windows, Linux and macOS. These checks do not certify real ACL restrictions, cloud placeholders or every filesystem.


## Approved cleanup development

A separate `cleanup plan`, `cleanup review`, and `cleanup execute` flow is implemented in v0.9.0. The restricted executor passed Windows refusal tests and an explicitly approved synthetic deletion test. Review its exact scope and limitations before use; each real plan still requires fresh explicit human approval. Audit and portable survey commands remain read-only. See [development status and restricted scope](docs/MILESTONE-9.md).

## Continuous validation

Pull requests and pushes to main run the full portable survey regressions on hosted Windows, Linux and macOS, plus Rust tests, formatting, lint and report-schema checks on Windows and Linux. The separately approved destructive Rust test stays ignored. Tests use disposable synthetic fixtures only; no project cleanup is performed by CI.

The minimum Rust toolchain and locked dependency advisories are checked separately. Install schema-test dependencies with python -m pip install -r requirements-dev.txt. Dependency changes require review; a successful advisory check is not a guarantee of absence of vulnerabilities.
