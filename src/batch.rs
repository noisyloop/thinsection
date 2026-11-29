use std::{io::Write, path::Path, fs};
use serde_json::json;

pub fn scan(root: &Path, recursive: bool, format: &str, threshold: Option<u8>, minimum: Option<u8>, out: &mut impl Write) -> Result<u8, Box<dyn std::error::Error>> {
    if format == "sarif" { return Err("batch SARIF is not supported; use json or text".into()); }
    let mut stack = vec![(root.to_path_buf(),0usize)];
    let (mut visited,mut success,mut errors,mut exceeded) = (0usize,0usize,0usize,false);
    while let Some((dir,depth)) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            visited += 1;
            if visited > 10000 { return Err("batch entry limit exceeded".into()); }
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() && recursive {
                if depth >= 64 { return Err("batch depth limit exceeded".into()); }
                stack.push((path,depth+1));
            } else if kind.is_file() {
                match super::read_report(&path) {
                    Ok(mut report) => {
                        success += 1;
                        exceeded |= super::exceeds(&report,threshold);
                        super::filter_findings(&mut report,minimum);
                        if format == "json" { writeln!(out,"{}",json!({"path":path.to_string_lossy(),"report":report}))?; }
                        else { writeln!(out,"\nFILE: {:?}",path)?; super::terminal::render(out,&report)?; }
                    }
                    Err(e) => {
                        errors += 1;
                        if format == "json" { writeln!(out,"{}",json!({"path":path.to_string_lossy(),"error":e.to_string()}))?; }
                        else { writeln!(out,"ERROR {:?}: {:?}",path,e.to_string())?; }
                    }
                }
            }
        }
    }
    if format == "json" { writeln!(out,"{}",json!({"summary":{"analyzed":success,"errors":errors,"visited":visited}}))?; }
    else { writeln!(out,"\nAnalyzed: {success}; errors: {errors}; entries visited: {visited}")?; }
    Ok(if errors > 0 {1} else if exceeded {2} else {0})
}
