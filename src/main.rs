#![forbid(unsafe_code)]
use goblin::{Object, mach::Mach};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() { return 0.0; }
    let mut counts = [0usize; 256];
    for &v in b { counts[v as usize] += 1; }
    counts.iter().filter(|&&n| n != 0).map(|&n| {
        let p = n as f64 / b.len() as f64;
        -p * p.log2()
    }).sum()
}

fn region(data: &[u8], name: &str, offset: u64, size: u64, writable: bool, executable: bool) -> Value {
    let bytes = offset.checked_add(size).and_then(|end| {
        data.get(usize::try_from(offset).ok()?..usize::try_from(end).ok()?)
    });
    let mut findings = Vec::new();
    if bytes.is_none() { findings.push("file_range_out_of_bounds"); }
    if writable && executable { findings.push("writable_executable"); }
    let e = bytes.filter(|b| b.len() <= 16 * 1024 * 1024).map(entropy);
    if size >= 1024 && e.is_some_and(|v| v >= 7.2) { findings.push("high_entropy"); }
    json!({"name":name,"offset":offset,"size":size,"writable":writable,"executable":executable,"entropy":e,"findings":findings})
}

fn macho(data: &[u8], m: &goblin::mach::MachO<'_>) -> Value {
    let segments: Vec<_> = m.segments.iter().map(|s| region(data, s.name().unwrap_or("<invalid>"), s.fileoff, s.filesize, s.initprot & 2 != 0, s.initprot & 4 != 0)).collect();
    json!({"format":"Mach-O","architecture":m.header.cputype,"entry":m.entry,"security":{"pie_flag":m.header.flags & 0x200000 != 0,"allow_stack_execution_flag":m.header.flags & 0x20000 != 0,"code_signature_command":m.load_commands.iter().any(|c| c.command.cmd() == 0x1d)},"segments":segments})
}

fn analyze(data: &[u8]) -> Result<Value,String> {
    let mut report = match Object::parse(data).map_err(|e| e.to_string())? {
        Object::Elf(e) => {
            let segments: Vec<_> = e.program_headers.iter().filter(|p| p.p_type == 1).map(|p| region(data,"PT_LOAD",p.p_offset,p.p_filesz,p.p_flags & 2 != 0,p.p_flags & 1 != 0)).collect();
            let sections: Vec<_> = e.section_headers.iter().filter(|s| s.sh_type != 8).map(|s| region(data,e.shdr_strtab.get_at(s.sh_name).unwrap_or("<invalid>"),s.sh_offset,s.sh_size,s.sh_flags & 1 != 0,s.sh_flags & 4 != 0)).collect();
            let stack = e.program_headers.iter().find(|p| p.p_type == 0x6474e551).map(|p| p.p_flags & 1 == 0);
            let relro = e.program_headers.iter().any(|p| p.p_type == 0x6474e552);
            let now = e.dynamic.as_ref().map(|d| d.dyns.iter().any(|v| v.d_tag == 24 || (v.d_tag == 30 && v.d_val & 8 != 0) || (v.d_tag == 0x6ffffffb && v.d_val & 1 != 0)));
            json!({"format":"ELF","architecture":e.header.e_machine,"entry":e.entry,"security":{"et_dyn":e.header.e_type == 3,"non_executable_stack":stack,"relro_segment":relro,"bind_now":now,"stack_chk_fail_symbol":e.dynsyms.iter().any(|s| e.dynstrtab.get_at(s.st_name)==Some("__stack_chk_fail"))},"sections":sections,"segments":segments})
        },
        Object::PE(p) => {
            let flags = p.header.optional_header.as_ref().map(|h| h.windows_fields.dll_characteristics);
            let sections: Vec<_> = p.sections.iter().map(|s| region(data,s.name().unwrap_or("<invalid>"),s.pointer_to_raw_data as u64,s.size_of_raw_data as u64,s.characteristics & 0x80000000 != 0,s.characteristics & 0x20000000 != 0)).collect();
            json!({"format":"PE","architecture":p.header.coff_header.machine,"entry_rva":p.entry,"security":{"dynamic_base_flag":flags.map(|f| f & 0x40 != 0),"nx_compat_flag":flags.map(|f| f & 0x100 != 0),"guard_cf_flag":flags.map(|f| f & 0x4000 != 0),"high_entropy_va_flag":flags.map(|f| f & 0x20 != 0)},"sections":sections})
        },
        Object::Mach(Mach::Binary(m)) => macho(data,&m),
        Object::Mach(Mach::Fat(f)) => {
            if f.narches > 128 { return Err("Too many Mach-O architectures".into()); }
            let mut slices = Vec::new();
            for (i, item) in f.iter_arches().enumerate() {
                let a = item.map_err(|e| e.to_string())?;
                let start = a.offset as usize;
                let end = start.checked_add(a.size as usize).ok_or("Slice overflow")?;
                let bytes = data.get(start..end).ok_or("Slice outside file")?;
                match f.get(i) {
                    Ok(goblin::mach::SingleArch::MachO(m)) => slices.push(json!({"offset":start,"size":a.size,"analysis":macho(bytes,&m)})),
                    Ok(_) => slices.push(json!({"offset":start,"size":a.size,"error":"Non-executable archive slice"})),
                    Err(e) => slices.push(json!({"offset":start,"size":a.size,"error":e.to_string()})),
                }
            }
            json!({"format":"Mach-O universal","slices":slices})
        },
        _ => return Err("Unsupported executable format".into())
    };
    annotate(&mut report);
    Ok(json!({"schema_version":1,"sha256":format!("{:x}",Sha256::digest(data)),"file_size":data.len(),"entropy":entropy(data),"analysis":report}))
}

// Detect overlapping file-backed regions within each region class.
fn annotate(report: &mut Value) {
    let mut findings = Vec::new();
    for key in ["sections", "segments"] {
        if let Some(regions) = report[key].as_array() {
            let mut ranges: Vec<_> = regions.iter().filter_map(|r| {
                let start = r["offset"].as_u64()?;
                let size = r["size"].as_u64()?;
                if size == 0 { return None; }
                Some((start,start.checked_add(size)?,r["name"].as_str().unwrap_or("").to_owned()))
            }).collect();
            ranges.sort_unstable();
            let mut max_end = 0;
            for (start,end,name) in ranges {
                if start < max_end {
                    findings.push(json!({"code":"overlapping_file_regions","region_type":key,"region":name,"offset":start}));
                }
                max_end = max_end.max(end);
            }
        }
    }
    report["structural_findings"] = json!(findings);
    if let Some(slices) = report["slices"].as_array_mut() {
        for slice in slices {
            if let Some(analysis) = slice.get_mut("analysis") { annotate(analysis); }
        }
    }
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("usage: thinsection FILE")?;
    if args.next().is_some() { return Err("usage: thinsection FILE".into()); }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() { return Err("regular file required".into()); }
    const LIMIT: u64 = 256 * 1024 * 1024;
    let mut data = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT { return Err("file exceeds 256 MiB limit".into()); }
    println!("{}",serde_json::to_string_pretty(&analyze(&data)?)?);
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => { eprintln!("thinsection: {e}"); std::process::ExitCode::FAILURE }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn entropy_bounds() {
        assert_eq!(entropy(&[]),0.0);
        assert_eq!(entropy(&[7;32]),0.0);
        assert_eq!(entropy(&(0..=255).collect::<Vec<u8>>()),8.0);
    }
    #[test] fn range_overflow() {
        let r = region(&[0;4],"test",u64::MAX,2,true,true);
        assert_eq!(r["findings"],json!(["file_range_out_of_bounds","writable_executable"]));
    }
    #[test] fn malformed() { assert!(analyze(&[0;8]).is_err()); }
}
