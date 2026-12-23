# Audit capabilities by milestone

[Return to the task guide](../README.md)

## Milestone 3

Optional provenance collection now fingerprints observed evidence sources and compares local revision claims and dependency targets with bounded observations. Matching local values remain unauthenticated consistency evidence. See [Milestone 3 validation](MILESTONE-3.md) and [comparison semantics](CORROBORATION.md). These audit features remain read-only; the separate approved cleanup command can delete exact approved files.

## Milestone 4

Cargo path dependencies now retain declared package names and version requirements and compare them with target manifests. Explicitly selected offline in-toto statements can be compared with selected file hashes. Neither capability verifies build execution or authenticated provenance. See [statement format and limits](STATEMENTS.md) and [Milestone 4 validation](MILESTONE-4.md).

```powershell
.\target\release\colossus.exe audit --root C:\dev\example --statement-file C:\dev\example\statement.json --hash-file C:\dev\example\build\output.bin --format json
```

## Milestone 5

Offline DSSE/Ed25519 verification accepts only explicitly supplied public keys. Signature status is separate from subject-digest agreement and build claims. No key is trusted by default. See [trust policy and supported envelopes](AUTHENTICATION.md) and [Milestone 5 validation](MILESTONE-5.md).

```powershell
.\target\release\colossus.exe audit --root C:\dev\example --statement-file C:\dev\example\envelope.json --hash-file C:\dev\example\build\output.bin --trusted-key release=PUBLIC_KEY_HEX --format json
```

Replace `PUBLIC_KEY_HEX` with the independently approved 64-character Ed25519 public key. This option does not install or persist trust configuration.

## Milestone 6

With `--provenance`, bounded adjacent Cargo.lock v3/v4 observations compare explicit package versions and declared local dependency targets with source-less lock entries. No resolver or build is run. See [lockfile scope and limits](LOCKFILES.md) and [Milestone 6 validation](MILESTONE-6.md).

## Milestone 7

Select a shared lockfile explicitly with `--provenance --cargo-lockfile C:\dev\workspace\member\Cargo.toml C:\dev\workspace\Cargo.lock`. Both files must be inventoried in authorized roots. Repeat the pair for additional members. These caller-selected associations do not verify Cargo workspace membership or resolver behavior. See [selection rules](LOCKFILES.md) and [Milestone 7 validation](MILESTONE-7.md).

## Milestone 8

Explicit Cargo lockfile selections now receive a separate check against observed literal workspace declarations. Exclusions, conflicting package.workspace paths and nested workspace declarations remain visible independently of lockfile version agreement. See [workspace declaration semantics](WORKSPACES.md) and [Milestone 8 validation](MILESTONE-8.md).
