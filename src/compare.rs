use serde_json::{json, Value};
use std::collections::BTreeMap;

fn counts(report: &Value) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    if let Some(items) = report["findings"].as_array() {
        for item in items {
            if let Some(id) = item["id"].as_str() { *counts.entry(id.to_owned()).or_default() += 1; }
        }
    }
    counts
}
pub fn compare(old: &Value, new: &Value) -> Value {
    let a = counts(old);
    let b = counts(new);
    let ids: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
    let changes: Vec<_> = ids.into_iter().filter_map(|id| {
        let before = a.get(id).copied().unwrap_or(0);
        let after = b.get(id).copied().unwrap_or(0);
        (before != after).then(|| json!({"id":id,"before":before,"after":after}))
    }).collect();
    json!({"comparison_schema":1,"identical_sha256":old["sha256"] == new["sha256"],"before":{"sha256":old["sha256"],"file_size":old["file_size"],"entropy":old["entropy"],"format":old["analysis"]["format"],"security":old["analysis"]["security"],"dependencies":old["analysis"]["dependencies"]},"after":{"sha256":new["sha256"],"file_size":new["file_size"],"entropy":new["entropy"],"format":new["analysis"]["format"],"security":new["analysis"]["security"],"dependencies":new["analysis"]["dependencies"]},"finding_count_changes":changes})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finding_delta() {
        let a = json!({"findings":[{"id":"TS001"}]});
        let b = json!({"findings":[{"id":"TS002"}]});
        let result = compare(&a,&b);
        assert_eq!(result["finding_count_changes"][0]["after"],0);
        assert_eq!(result["finding_count_changes"][1]["after"],1);
    }
}
