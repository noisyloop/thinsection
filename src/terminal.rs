use serde_json::Value;
use std::io::{self, Write};

pub fn render(out: &mut impl Write, report: &Value) -> io::Result<()> {
    writeln!(out,"THINSECTION {}",env!("CARGO_PKG_VERSION"))?;
    writeln!(out,"SHA-256: {}",report["sha256"].as_str().unwrap_or("unknown"))?;
    writeln!(out,"Bytes: {} | Entropy: {:.2}/8",report["file_size"],report["entropy"].as_f64().unwrap_or(0.0))?;
    posture(out,&report["analysis"])?;
    writeln!(out,"\nFINDINGS")?;
    if let Some(items) = report["findings"].as_array() {
        for f in items {
            writeln!(out,"[{}] {} {}",f["severity"].as_str().unwrap_or("unknown").to_uppercase(),f["id"].as_str().unwrap_or("?"),f["message"].as_str().unwrap_or(""))?;
            writeln!(out,"  Evidence: {}",f["evidence"])?;
        }
        writeln!(out,"{} finding(s); not a malware verdict.",items.len())?;
    }
    Ok(())
}
fn posture(out: &mut impl Write, a: &Value) -> io::Result<()> {
    writeln!(out,"\nFORMAT: {} | Architecture: {}",a["format"],a["architecture"])?;
    if let Some(flags) = a["security"].as_object() {
        for (key,value) in flags {
            writeln!(out,"  {}: {}",key,match value.as_bool(){Some(true)=>"present / true",Some(false)=>"absent / false",None=>"unknown"})?;
        }
    }
    if let Some(slices) = a["slices"].as_array() {
        for s in slices {
            writeln!(out,"Slice at {}",s["offset"])?;
            if let Some(v) = s.get("analysis") { posture(out,v)?; }
            else { writeln!(out,"  Error: {}",s["error"])?; }
        }
    }
    Ok(())
}
