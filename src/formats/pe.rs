use crate::region;
use serde_json::{json, Value};
pub(crate) fn inspect(data: &[u8], p: goblin::pe::PE<'_>) -> Value {
            let flags = p.header.optional_header.as_ref().map(|h| h.windows_fields.dll_characteristics);
            let sections: Vec<_> = p.sections.iter().map(|s| region(data,s.name().unwrap_or("<invalid>"),s.pointer_to_raw_data as u64,s.size_of_raw_data as u64,s.characteristics & 0x80000000 != 0,s.characteristics & 0x20000000 != 0)).collect();
            let entry_mapped = p.sections.iter().any(|s| s.characteristics & 0x20000000 != 0 && (p.entry as u64).checked_sub(s.virtual_address as u64).is_some_and(|d| d < s.size_of_raw_data as u64 && d < s.virtual_size.max(s.size_of_raw_data) as u64));
            json!({"entry_executable_file_backed":if p.entry == 0 {None} else {Some(entry_mapped)},"dependencies":p.libraries,"format":"PE","architecture":p.header.coff_header.machine,"entry_rva":p.entry,"security":{"dynamic_base_flag":flags.map(|f| f & 0x40 != 0),"nx_compat_flag":flags.map(|f| f & 0x100 != 0),"guard_cf_flag":flags.map(|f| f & 0x4000 != 0),"high_entropy_va_flag":flags.map(|f| f & 0x20 != 0)},"sections":sections})
}
