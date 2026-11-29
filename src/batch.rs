use std::{io::Write, path::Path, fs};
use serde_json::json;

pub fn scan(root: &Path, recursive: bool, format: &str, threshold: Option<u8>, minimum: Option<u8>, jobs: usize, out: &mut impl Write) -> Result<u8, Box<dyn std::error::Error>> {
    let mut paths = Vec::new();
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
                paths.push(path);
            }
        }
    }
    paths.sort();
    if format == "sarif" { write!(out,"{{\"version\":\"2.1.0\",\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"runs\":[")?; }
    let mut first_run = true;
    for chunk in paths.chunks(jobs) {
        let reports = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk.iter().map(|path| scope.spawn(move || super::read_report(path).map_err(|e| e.to_string()))).collect();
            handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err("analysis worker panicked".into()))).collect::<Vec<_>>()
        });
        for (path,result) in chunk.iter().zip(reports) {
                match result {
                    Ok(mut report) => {
                        success += 1;
                        exceeded |= super::exceeds(&report,threshold);
                        super::filter_findings(&mut report,minimum);
                        if format == "json" { writeln!(out,"{}",json!({"path":path.to_string_lossy(),"report":report}))?; }
                        else if format == "sarif" {
                            let mut sarif = super::sarif::render(&report);
                            let run = &mut sarif["runs"][0];
                            run["properties"] = json!({"inputPath":path.to_string_lossy()});
                            if !first_run { write!(out,",")?; }
                            first_run = false;
                            serde_json::to_writer(&mut *out,run)?;
                        }
                        else { writeln!(out,"\nFILE: {:?}",path)?; super::terminal::render(out,&report)?; }
                    }
                    Err(e) => {
                        errors += 1;
                        if format == "json" { writeln!(out,"{}",json!({"path":path.to_string_lossy(),"error":e.to_string()}))?; }
                        else if format == "sarif" { eprintln!("ERROR {:?}: {:?}",path,e); }
                        else { writeln!(out,"ERROR {:?}: {:?}",path,e.to_string())?; }
                    }
                }
        }
    }
    if format == "json" { writeln!(out,"{}",json!({"summary":{"analyzed":success,"errors":errors,"visited":visited}}))?; }
    else if format == "sarif" { writeln!(out,"]}}")?; eprintln!("Analyzed: {success}; errors: {errors}; entries visited: {visited}"); }
    else { writeln!(out,"\nAnalyzed: {success}; errors: {errors}; entries visited: {visited}")?; }
    Ok(if errors > 0 {1} else if exceeded {2} else {0})
}
