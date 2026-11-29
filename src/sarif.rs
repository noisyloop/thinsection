use serde_json::{json, Value};
pub fn render(report: &Value) -> Value {
    let mut rules = std::collections::BTreeMap::new();
    let mut results = Vec::new();
    if let Some(items) = report["findings"].as_array() {
        for f in items {
            let id = f["id"].as_str().unwrap_or("unknown");
            rules.entry(id).or_insert_with(|| json!({"id":id,"shortDescription":{"text":f["message"]}}));
            let level = match f["severity"].as_str() {
                Some("high") => "error",
                Some("medium" | "low") => "warning",
                _ => "note",
            };
            results.push(json!({"ruleId":id,"level":level,"message":{"text":f["message"]},"properties":{"evidence":f["evidence"],"confidence":f["confidence"],"sha256":report["sha256"]}}));
        }
    }
    json!({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"thinsection","version":env!("CARGO_PKG_VERSION"),"rules":rules.into_values().collect::<Vec<_>>()}},"results":results}]})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn severity_mapping() {
        let r = render(&json!({"findings":[{"id":"TS001","severity":"high","message":"test"}]}));
        assert_eq!(r["runs"][0]["results"][0]["level"],"error");
        assert_eq!(r["version"],"2.1.0");
    }
}
