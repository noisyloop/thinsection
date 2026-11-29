use serde_json::{json, Value};

pub fn candidates(data: &[u8]) -> Value {
    let mut hits = Vec::new();
    let limit = data.len().min(64 * 1024 * 1024);
    for i in 1..limit {
        let tail = &data[i..];
        let kind = if tail.starts_with(b"\x7fELF") && tail.len() >= 52 && matches!(tail[4],1|2) && matches!(tail[5],1|2) && tail[6] == 1 {
            "ELF"
        } else if tail.starts_with(b"MZ") && tail.len() >= 64 {
            let offset = u32::from_le_bytes([tail[60],tail[61],tail[62],tail[63]]) as usize;
            if offset >= 64 && tail.get(offset..).is_some_and(|s| s.starts_with(b"PE\0\0")) { "PE" } else { continue; }
        } else if tail.len() >= 32 && matches!(&tail[..4], [0xcf,0xfa,0xed,0xfe] | [0xfe,0xed,0xfa,0xcf] | [0xce,0xfa,0xed,0xfe] | [0xfe,0xed,0xfa,0xce]) {
            "Mach-O"
        } else { continue; };
        if hits.len() == 128 { return json!({"candidates":hits,"truncated":true,"scan_limit_bytes":limit}); }
        hits.push(json!({"offset":i,"format":kind,"confidence":"low"}));
    }
    json!({"candidates":hits,"truncated":limit < data.len(),"scan_limit_bytes":limit})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_nested_elf_header() {
        let mut data = vec![0;64];
        data[8..15].copy_from_slice(b"\x7fELF\x02\x01\x01");
        assert_eq!(candidates(&data)["candidates"][0]["offset"],8);
    }
}
