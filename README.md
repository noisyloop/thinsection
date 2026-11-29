# Thinsection

**Static executable security triage. Evidence, not verdicts.**

[![CI](https://github.com/noisyloop/thinsection/actions/workflows/ci.yml/badge.svg)](https://github.com/noisyloop/thinsection/actions/workflows/ci.yml)

Thinsection is an offline Rust command-line utility and library for inspecting ELF, PE and Mach-O executables without running them. Designed for reverse engineering, security review and incident-response triage.

## Features

| Capability | ELF | PE | Mach-O |
| --- | --- | --- | --- |
| Architecture and entry metadata | Yes | Yes | Yes |
| SHA-256 and entropy | Yes | Yes | Yes |
| Security mitigation indicators | Yes | Yes | Yes |
| File-backed region checks | Yes | Yes | Yes |
| Dependency names | Yes | Yes | Yes |
| Imported symbols | Yes | Yes | Yes |
| Entry mapping heuristic | Yes | Yes | Yes |
| Universal containers | N/A | N/A | Yes |

## Installation

Requires Rust 1.85 or newer.

```sh
git clone https://github.com/noisyloop/thinsection.git
cd thinsection
cargo build --release
cargo install --path .
```

## Usage

```sh
thinsection scan ./binary
thinsection scan ./binary --format json
thinsection scan ./binary --format json --fail-on high
thinsection scan ./binary --format sarif > results.sarif
thinsection --version
```

The legacy invocation `thinsection FILE` emits JSON. The scan command defaults to text. Exit codes: 0 successful analysis; 1 error; 2 finding at or above the selected low, medium or high threshold.

## Security posture

- ELF: ET_DYN, GNU stack, RELRO, BIND_NOW and stack-check symbol indicators.
- PE: dynamic base, NX compatibility, CFG and high entropy VA flags.
- Mach-O: PIE, stack execution and code signature load-command indicators.

Flags and symbol presence do not prove runtime enforcement. ET_DYN alone does not establish PIE. A signature command does not establish signature validity.

## Finding catalog

| ID | Severity | Description |
| --- | --- | --- |
| TS001 | High | File region out of bounds |
| TS002 | Medium | Writable and executable region |
| TS003 | Info | High entropy heuristic |
| TS004 | Low | Overlapping file regions |
| TS005 | Medium | Architecture slice analysis failure |
| TS006 | Medium | Entry not mapped to executable file-backed region |
| TS007 | Medium | ELF load file size exceeds memory size |
| TS008 | Medium | PE raw section data starts at offset zero |
| TS009 | Medium | ELF load segment alignment is inconsistent |
| TS010 | Info | Trailing PE data beyond headers and raw sections |

JSON schema version 2 includes SHA-256, file size, entropy, format analysis and findings with IDs, severity, confidence and evidence. Universal binary region offsets are slice-relative; slice offsets identify their position in the container. Zero entry points are treated as unknown. Findings require analyst interpretation and are not malware verdicts.

## Library

```rust
let bytes = std::fs::read("sample")?;
let report = thinsection::analyze(&bytes)?;
println!("{}", report);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Development

```sh
cargo test
cargo build --release
```

CI builds and tests on Linux, Windows and macOS. Native executable integration tests inspect the compiled scanner itself.

## Limits and safety

The CLI limits input to 256 MiB. Universal Mach-O is limited to 128 slices. Region entropy is omitted above 16 MiB; high entropy is flagged at 7.2 bits/byte or higher for regions of at least 1024 bytes. Import lists are capped at 10,000 entries. The library accepts caller-provided bytes and does not enforce the CLI file size limit. Malformed inputs may fail parsing rather than yield partial reports. Resource exhaustion has not been fully audited; use process isolation and resource limits for hostile samples. No target execution or scanner network access is intended.

## Roadmap

- Expanded structural checks and overlay detection
- Expanded malformed fixtures and fuzz coverage
- SARIF consumer compatibility testing and batch scanning
- Tagged release publication

Current development version: 0.2.0-rc.1. This is a release candidate, not a published stable release. Check CI before relying on a revision.

SARIF 2.1.0 output includes rule IDs, severity mapping and evidence properties. Binary findings currently have no source locations; compatibility with specific SARIF consumers has not been verified. Deterministic malformed-input regression tests complement native executable tests but do not replace fuzzing.

## Fuzzing and build artifacts

Run `cargo +nightly fuzz run analyze` after installing cargo-fuzz. The Fuzz workflow runs weekly, on harness changes and on demand with a bounded runtime and input size. The Release builds workflow runs on release metadata or workflow changes and can be dispatched manually to build and test native Linux, Windows and macOS binaries and upload workflow artifacts. It does not publish GitHub releases.

PE trailing data can include Authenticode certificates and other legitimate content. TS010 is informational, not a packing or malware verdict.

## Batch scanning

```sh
thinsection scan ./samples --recursive --format json > results.jsonl
```

Directory scans default to immediate files; `--recursive` descends into subdirectories. Directory entries that are symlinks are skipped. Batch JSON is newline-delimited JSON with one report or error per file and a final summary. Non-executables are reported as errors. Exit 1 takes precedence over severity exit 2. Traversal is limited to 10,000 entries and 64 nested levels; traversal errors stop the scan. Batch SARIF emits one run per successfully analyzed file; errors and summary go to stderr. Do not write output into the scanned directory. Symlink checks are not race-proof; use isolated, stable input directories.

## Analyst commands

```sh
thinsection compare ./old_binary ./new_binary
thinsection explain TS002
```

Comparison emits JSON with before/after hashes, sizes, entropy, format, top-level mitigation and dependency metadata, and changes in finding counts by ID. It does not perform byte-level diffing or match individual finding locations; universal Mach-O slice-level mitigation changes are not compared. The explain command provides offline descriptions for TS001–TS010.

## Embedded headers and report filtering

The JSON `embedded` field lists up to 128 low-confidence header candidates starting within the first 64 MiB, excluding offset zero. Candidates are not recursively parsed or extracted; ordinary universal Mach-O slices and coincidental signatures may appear. The `truncated` flag indicates the search or candidate limit was reached.

```sh
thinsection scan ./binary --min-severity medium --format json
thinsection scan ./samples --recursive --min-severity high
```

The filter applies to the standardized findings array, not raw structural evidence or embedded candidates. `--fail-on` evaluates the unfiltered findings independently.

## Parallel analysis

```sh
thinsection scan ./samples --recursive --jobs 4 --format sarif > results.sarif
```

The default is one worker; `--jobs` accepts 1–4 for directory scans. Paths are collected and sorted before processing bounded groups of workers. Parallel workers can each read up to 256 MiB plus parser/report overhead. Batch SARIF streams runs with input paths in custom properties, not standard artifact locations. Consumer compatibility remains unverified.

## Contextual security indicators

Analysis reports include categorized imports, debug region names and possible packer region names. These are limited exact-name heuristics, not behavior analysis or malware classifications. PE certificate directory and Mach-O signature command metadata include declared offsets, sizes and file-bound checks. `verified: false` means cryptographic verification was not performed, not that a signature failed verification. ELF signature verification is not provided.
