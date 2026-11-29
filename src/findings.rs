use serde_json::{json, Value};

pub fn collect(report: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    visit(report, 0, &mut out);
    out
}

fn visit(report: &Value, base: u64, out: &mut Vec<Value>) {
    if report["entry_executable_file_backed"].as_bool() == Some(false) {
        out.push(json!({"id":"TS006","severity":"medium","confidence":"high","message":"Entry point is not mapped to an executable file-backed region","evidence":{"slice_offset":base,"format":report["format"],"entry":report["entry"],"entry_rva":report["entry_rva"]}}));
    }
    if let Some(items) = report["format_anomalies"].as_array() {
        for item in items {
            let (id,message) = match item["code"].as_str() {
                Some("load_file_exceeds_memory") => ("TS007","ELF load segment file size exceeds memory size"),
                Some("section_raw_data_at_zero") => ("TS008","PE section declares raw data at file offset zero"),
                Some("invalid_load_alignment") => ("TS009","ELF load segment alignment is inconsistent"),
                _ => continue,
            };
            out.push(json!({"id":id,"severity":"medium","confidence":"high","message":message,"evidence":item}));
        }
    }
    if report["trailing_data"].is_object() {
        out.push(json!({"id":"TS010","severity":"info","confidence":"high","message":"Bytes follow PE headers and raw sections; may include certificates or legitimate overlay","evidence":report["trailing_data"]}));
    }
    for kind in ["sections", "segments"] {
        if let Some(regions) = report[kind].as_array() {
            for r in regions {
                if let Some(codes) = r["findings"].as_array() {
                    for code in codes.iter().filter_map(Value::as_str) {
                        let (id, severity, confidence, message) = match code {
                            "file_range_out_of_bounds" => ("TS001","high","high","Region extends beyond available file bytes"),
                            "writable_executable" => ("TS002","medium","high","Region declares write and execute permissions"),
                            "high_entropy" => ("TS003","info","low","Region entropy exceeds heuristic threshold"),
                            _ => continue,
                        };
                        out.push(json!({"id":id,"severity":severity,"confidence":confidence,"message":message,"evidence":{"slice_offset":base,"region_type":kind,"name":r["name"],"offset":r["offset"],"size":r["size"],"entropy":r["entropy"]}}));
                    }
                }
            }
        }
    }
    if let Some(items) = report["structural_findings"].as_array() {
        for item in items {
            out.push(json!({"id":"TS004","severity":"low","confidence":"high","message":"Overlapping file regions; may be legitimate","evidence":{"slice_offset":base,"detail":item}}));
        }
    }
    if let Some(slices) = report["slices"].as_array() {
        for s in slices {
            let offset = s["offset"].as_u64().unwrap_or(0);
            if let Some(a) = s.get("analysis") { visit(a,offset,out); }
            else { out.push(json!({"id":"TS005","severity":"medium","confidence":"high","message":"Architecture slice could not be analyzed","evidence":s})); }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_id() {
        let r = json!({"sections":[{"name":"test","offset":0,"size":4,"findings":["writable_executable"]}]});
        assert_eq!(collect(&r)[0]["id"],"TS002");
    }
}
