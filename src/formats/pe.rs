use crate::region;
use serde_json::{json, Value};
pub(crate) fn inspect(data: &[u8], p: goblin::pe::PE<'_>) -> Value {
            let flags = p.header.optional_header.as_ref().map(|h| h.windows_fields.dll_characteristics);
            let sections: Vec<_> = p.sections.iter().map(|s| region(data,s.name().unwrap_or("<invalid>"),s.pointer_to_raw_data as u64,s.size_of_raw_data as u64,s.characteristics & 0x80000000 != 0,s.characteristics & 0x20000000 != 0)).collect();
            let entry_mapped = p.sections.iter().any(|s| s.characteristics & 0x20000000 != 0 && (p.entry as u64).checked_sub(s.virtual_address as u64).is_some_and(|d| d < s.size_of_raw_data as u64 && (s.pointer_to_raw_data as u64).checked_add(d).is_some_and(|o| o < data.len() as u64)));
            let imports: Vec<_> = p.imports.iter().take(10000).map(|i| json!({"name":i.name,"library":i.dll})).collect();
            let anomalies: Vec<_> = p.sections.iter().filter(|s| s.size_of_raw_data != 0 && s.pointer_to_raw_data == 0).map(|s| json!({"code":"section_raw_data_at_zero","name":s.name().unwrap_or("<invalid>"),"size":s.size_of_raw_data})).collect();
            let overlay = p.header.optional_header.as_ref().and_then(|h| {
                let end = p.sections.iter().filter(|s| s.size_of_raw_data != 0).map(|s| s.pointer_to_raw_data as u64 + s.size_of_raw_data as u64).max().unwrap_or(0).max(h.windows_fields.size_of_headers as u64);
                (end < data.len() as u64).then(|| json!({"offset":end,"size":data.len() as u64-end}))
            });
            let certificate = p.header.optional_header.as_ref().and_then(|h| h.data_directories.get_certificate_table()).map(|d| {
                let offset = d.virtual_address as u64;
                let size = d.size as u64;
                json!({"offset":offset,"size":size,"range_in_file":offset != 0 && size != 0 && offset.checked_add(size).is_some_and(|end| end <= data.len() as u64),"verified":false})
            });
            json!({"certificate_directory":certificate,"trailing_data":overlay,"imports":imports,"format_anomalies":anomalies,"entry_executable_file_backed":if p.entry == 0 {None} else {Some(entry_mapped)},"dependencies":p.libraries,"format":"PE","architecture":p.header.coff_header.machine,"entry_rva":p.entry,"security":{"dynamic_base_flag":flags.map(|f| f & 0x40 != 0),"nx_compat_flag":flags.map(|f| f & 0x100 != 0),"guard_cf_flag":flags.map(|f| f & 0x4000 != 0),"high_entropy_va_flag":flags.map(|f| f & 0x20 != 0)},"sections":sections})
}
