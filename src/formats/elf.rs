use crate::region;
use serde_json::{json, Value};
pub(crate) fn inspect(data: &[u8], e: goblin::elf::Elf<'_>) -> Value {
            let segments: Vec<_> = e.program_headers.iter().filter(|p| p.p_type == 1).map(|p| region(data,"PT_LOAD",p.p_offset,p.p_filesz,p.p_flags & 2 != 0,p.p_flags & 1 != 0)).collect();
            let sections: Vec<_> = e.section_headers.iter().filter(|s| s.sh_type != 8).map(|s| region(data,e.shdr_strtab.get_at(s.sh_name).unwrap_or("<invalid>"),s.sh_offset,s.sh_size,s.sh_flags & 1 != 0,s.sh_flags & 4 != 0)).collect();
            let stack = e.program_headers.iter().find(|p| p.p_type == 0x6474e551).map(|p| p.p_flags & 1 == 0);
            let relro = e.program_headers.iter().any(|p| p.p_type == 0x6474e552);
            let now = e.dynamic.as_ref().map(|d| d.dyns.iter().any(|v| v.d_tag == 24 || (v.d_tag == 30 && v.d_val & 8 != 0) || (v.d_tag == 0x6ffffffb && v.d_val & 1 != 0)));
            let entry_mapped = e.program_headers.iter().any(|p| p.p_type == 1 && p.p_flags & 1 != 0 && e.entry.checked_sub(p.p_vaddr).is_some_and(|d| d < p.p_filesz && d < p.p_memsz && p.p_offset.checked_add(d).is_some_and(|o| o < data.len() as u64)));
            let imports: Vec<_> = e.dynsyms.iter().filter(|s| s.st_shndx == 0 && s.st_name != 0).filter_map(|s| e.dynstrtab.get_at(s.st_name)).take(10000).collect();
            let mut anomalies: Vec<_> = e.program_headers.iter().filter(|p| p.p_type == 1 && p.p_filesz > p.p_memsz).map(|p| json!({"code":"load_file_exceeds_memory","offset":p.p_offset,"file_size":p.p_filesz,"memory_size":p.p_memsz})).collect();
            for p in e.program_headers.iter().filter(|p| p.p_type == 1 && p.p_align > 1) {
                if !p.p_align.is_power_of_two() || p.p_offset % p.p_align != p.p_vaddr % p.p_align {
                    anomalies.push(json!({"code":"invalid_load_alignment","offset":p.p_offset,"virtual_address":p.p_vaddr,"alignment":p.p_align}));
                }
            }
            json!({"imports":imports,"format_anomalies":anomalies,"entry_executable_file_backed":if e.entry == 0 {None} else {Some(entry_mapped)},"dependencies":e.libraries,"format":"ELF","architecture":e.header.e_machine,"entry":e.entry,"security":{"et_dyn":e.header.e_type == 3,"non_executable_stack":stack,"relro_segment":relro,"bind_now":now,"stack_chk_fail_symbol":e.dynsyms.iter().any(|s| e.dynstrtab.get_at(s.st_name)==Some("__stack_chk_fail"))},"sections":sections,"segments":segments})
}
