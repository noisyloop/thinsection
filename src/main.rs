#![forbid(unsafe_code)]
use std::{io::{Read, Write}, ffi::OsString};
use thinsection::analyze;
mod terminal;
mod sarif;
mod batch;
mod compare;
mod explain;

const HELP: &str = "Usage: thinsection FILE\n       thinsection scan FILE|DIR [--recursive] [--jobs 1-4] [--min-severity info|low|medium|high] [--format text|json|sarif] [--fail-on low|medium|high]\n       thinsection compare OLD NEW\n       thinsection explain ID\n       thinsection --version";

fn rank(s: &str) -> Option<u8> {
    match s { "info" => Some(0), "low" => Some(1), "medium" => Some(2), "high" => Some(3), _ => None }
}
fn run() -> Result<u8,Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or(HELP)?;
    if first == "--help" || first == "-h" { println!("{HELP}"); return Ok(0); }
    if first == "--version" { println!("thinsection {}",env!("CARGO_PKG_VERSION")); return Ok(0); }
    if first == "explain" {
        let id = args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?;
        if args.next().is_some() { return Err(HELP.into()); }
        println!("{}",explain::explain(&id.to_ascii_uppercase()).ok_or("unknown finding ID")?);
        return Ok(0);
    }
    if first == "compare" {
        let old = args.next().ok_or(HELP)?;
        let new = args.next().ok_or(HELP)?;
        if args.next().is_some() { return Err(HELP.into()); }
        let a = read_report(std::path::Path::new(&old))?;
        let b = read_report(std::path::Path::new(&new))?;
        println!("{}",serde_json::to_string_pretty(&compare::compare(&a,&b))?);
        return Ok(0);
    }
    let scan = first == "scan";
    let path: OsString = if scan { args.next().ok_or(HELP)? } else { first };
    let mut format = if scan {"text".to_owned()} else {"json".to_owned()};
    let mut threshold = None;
    let mut recursive = false;
    let mut minimum = None;
    let mut jobs = None;
    while let Some(arg) = args.next() {
        if !scan { return Err(HELP.into()); }
        match arg.to_str() {
            Some("--jobs") => {
                let value = args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?;
                jobs = Some(value.parse::<usize>().ok().filter(|n| (1..=4).contains(n)).ok_or("--jobs must be 1-4")?);
            }
            Some("--min-severity") => {
                let value = args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?;
                minimum = Some(rank(&value).ok_or("invalid severity")?);
            }
            Some("--recursive") => recursive = true,
            Some("--format") => {
                format = args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?;
                if format != "text" && format != "json" && format != "sarif" { return Err("invalid output format".into()); }
            }
            Some("--fail-on") => {
                let value = args.next().and_then(|v| v.into_string().ok()).ok_or(HELP)?;
                threshold = Some(rank(&value).filter(|v| *v > 0).ok_or("invalid severity")?);
            }
            _ => return Err(HELP.into()),
        }
    }
    let path = std::path::Path::new(&path);
    if scan && std::fs::symlink_metadata(path)?.is_dir() {
        return batch::scan(path,recursive,&format,threshold,minimum,jobs.unwrap_or(1),&mut std::io::stdout().lock());
    }
    if recursive || jobs.is_some() { return Err("--recursive and --jobs require a directory".into()); }
    let mut report = read_report(path)?;
    let exceeded = exceeds(&report,threshold);
    filter_findings(&mut report,minimum);
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if format == "json" { serde_json::to_writer_pretty(&mut out,&report)?; writeln!(out)?; }
    else if format == "sarif" { serde_json::to_writer_pretty(&mut out,&sarif::render(&report))?; writeln!(out)?; }
    else { terminal::render(&mut out,&report)?; }
    Ok(if exceeded {2} else {0})
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(e) => { eprintln!("thinsection: {e}"); std::process::ExitCode::FAILURE }
    }
}

fn read_report(path: &std::path::Path) -> Result<serde_json::Value,Box<dyn std::error::Error>> {
    if !std::fs::metadata(path)?.is_file() { return Err("regular file required".into()); }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() { return Err("regular file required".into()); }
    const LIMIT: u64 = 256 * 1024 * 1024;
    let mut data = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT { return Err("file exceeds 256 MiB limit".into()); }
    Ok(analyze(&data)?)
}
fn exceeds(report: &serde_json::Value, threshold: Option<u8>) -> bool {
    threshold.is_some_and(|t| report["findings"].as_array().is_some_and(|a| a.iter().any(|f| f["severity"].as_str().and_then(rank).is_some_and(|v| v >= t))))
}

fn filter_findings(report: &mut serde_json::Value, minimum: Option<u8>) {
    if let Some(level) = minimum {
        if let Some(items) = report["findings"].as_array_mut() {
            items.retain(|f| f["severity"].as_str().and_then(rank).is_some_and(|v| v >= level));
        }
    }
}
