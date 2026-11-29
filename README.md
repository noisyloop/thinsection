# Thinsection

Static executable security triage for ELF, PE and thin and universal Mach-O binaries. No target execution or network access by the scanner.

## Usage

Requires Rust 1.85 or newer.

```sh
cargo build --release
cargo run --release -- /path/to/binary
cargo test
```

JSON reports include SHA-256, entropy, architecture identifiers, format-specific mitigation indicators and file-backed region findings. High entropy (>=7.2 bits/byte for regions >=1024 bytes) is a heuristic, not a malware verdict. Mitigation flags and symbol presence do not prove runtime enforcement. A Mach-O signature command does not establish signature validity. ELF ET_DYN alone does not prove PIE. Universal Mach-O containers are analyzed per architecture (up to 128 slices); slice errors are reported separately when possible. Overlapping nonempty file ranges are flagged within each region class and require analyst interpretation. Region entropy is omitted above 16 MiB to limit repeated scanning. Input is limited to 256 MiB. Malformed files may fail parsing rather than produce partial reports. Parser resource exhaustion has not been audited; isolate hostile samples.

## Report schema v2

The top-level `findings` array provides stable IDs TS001–TS006, severity, confidence and evidence. Region offsets within universal binaries are slice-relative; `slice_offset` identifies the slice. ELF and PE reports include dependency names and an entry mapping heuristic (null for zero entry). Findings are not malware verdicts. The Rust library exposes `thinsection::analyze(&[u8])` for embedding. Schema v2 adds findings and is not guaranteed compatible with strict v1 consumers.

## CLI

```sh
thinsection scan ./binary
thinsection scan ./binary --format json --fail-on high
thinsection --version
```

The legacy `thinsection FILE` invocation still emits JSON. The `scan` command defaults to text. Exit status 0 indicates successful analysis, 1 indicates an error, and 2 indicates a finding at or above the requested severity threshold. Mitigation indicators are not included in this threshold unless represented as findings.
