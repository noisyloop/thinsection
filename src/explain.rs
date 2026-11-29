pub fn explain(id: &str) -> Option<&'static str> {
    match id {
        "TS001" => Some("High: declared region exceeds available bytes. Inspect file offsets and sizes; truncation or malformed headers may be responsible."),
        "TS002" => Some("Medium: region declares write and execute permissions. Review whether runtime code generation or unusual layout explains this."),
        "TS003" => Some("Info: high entropy may indicate compressed, encrypted or otherwise dense data. It is not a malware verdict."),
        "TS004" => Some("Low: file regions overlap within one region class. Review layout; some overlaps are legitimate."),
        "TS005" => Some("Medium: a universal Mach-O slice could not be analyzed. Inspect the slice error and container metadata."),
        "TS006" => Some("Medium: nonzero entry point does not map to executable file-backed bytes under the scanner heuristic."),
        "TS007" => Some("Medium: ELF load segment declares more file bytes than memory bytes."),
        "TS008" => Some("Medium: PE section declares nonempty raw data starting at offset zero."),
        "TS009" => Some("Medium: ELF load alignment is not a power of two or file and virtual offsets are incongruent."),
        "TS010" => Some("Info: PE trailing bytes may contain certificates, installer data or other legitimate overlays."),
        _ => None,
    }
}
