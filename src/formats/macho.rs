use crate::region;
use serde_json::{json, Value};
pub(crate) fn macho(data: &[u8], m: &goblin::mach::MachO<'_>) -> Value {
    let segments: Vec<_> = m.segments.iter().map(|s| region(data, s.name().unwrap_or("<invalid>"), s.fileoff, s.filesize, s.initprot & 2 != 0, s.initprot & 4 != 0)).collect();
    json!({"format":"Mach-O","architecture":m.header.cputype,"entry":m.entry,"security":{"pie_flag":m.header.flags & 0x200000 != 0,"allow_stack_execution_flag":m.header.flags & 0x20000 != 0,"code_signature_command":m.load_commands.iter().any(|c| c.command.cmd() == 0x1d)},"segments":segments})
}

