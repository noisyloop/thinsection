use crate::region;
use serde_json::{json, Value};
pub(crate) fn macho(data: &[u8], m: &goblin::mach::MachO<'_>) -> Value {
    let segments: Vec<_> = m.segments.iter().map(|s| region(data, s.name().unwrap_or("<invalid>"), s.fileoff, s.filesize, s.initprot & 2 != 0, s.initprot & 4 != 0)).collect();
    let entry_mapped = m.segments.iter().any(|s| s.initprot & 4 != 0 && m.entry.checked_sub(s.vmaddr).is_some_and(|d| d < s.filesize && d < s.vmsize && s.fileoff.checked_add(d).is_some_and(|o| o < data.len() as u64)));
    let (imports, import_error) = match m.imports() {
        Ok(items) => (items.iter().take(10000).map(|i| json!({"name":i.name,"library":i.dylib})).collect::<Vec<_>>(),None),
        Err(e) => (Vec::new(),Some(e.to_string())),
    };
    let signatures: Vec<_> = m.load_commands.iter().filter_map(|c| {
        if c.command.cmd() != 0x1d { return None; }
        let bytes = data.get(c.offset..c.offset.checked_add(16)?)?;
        let little = data.starts_with(&[0xcf,0xfa,0xed,0xfe]) || data.starts_with(&[0xce,0xfa,0xed,0xfe]);
        let read = |b: &[u8]| {
            let a = [b[0],b[1],b[2],b[3]];
            if little { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
        };
        let offset = read(&bytes[8..12]) as u64;
        let size = read(&bytes[12..16]) as u64;
        Some(json!({"offset":offset,"size":size,"range_in_file":offset != 0 && size != 0 && offset.checked_add(size).is_some_and(|end| end <= data.len() as u64),"verified":false}))
    }).collect();
    json!({"signature_ranges":signatures,"imports":imports,"import_error":import_error,"entry_executable_file_backed":if m.entry == 0 {None} else {Some(entry_mapped)},"dependencies":m.libs,"format":"Mach-O","architecture":m.header.cputype,"entry":m.entry,"security":{"pie_flag":m.header.flags & 0x200000 != 0,"allow_stack_execution_flag":m.header.flags & 0x20000 != 0,"code_signature_command":m.load_commands.iter().any(|c| c.command.cmd() == 0x1d)},"segments":segments})
}

