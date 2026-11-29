#![forbid(unsafe_code)]
use std::io::Read;
use thinsection::analyze;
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
