use serde_json::{json, Value};

fn category(name: &str) -> Option<&'static str> {
    match name.trim_start_matches('_').split('@').next().unwrap_or("") {
        "VirtualAlloc" | "VirtualProtect" | "mmap" | "mprotect" => Some("memory_management"),
        "CreateRemoteThread" | "WriteProcessMemory" | "ptrace" | "process_vm_writev" => Some("process_interaction"),
        "LoadLibraryA" | "LoadLibraryW" | "GetProcAddress" | "dlopen" | "dlsym" => Some("dynamic_loading"),
        "IsDebuggerPresent" | "CheckRemoteDebuggerPresent" => Some("debugger_detection"),
        "socket" | "connect" | "WSAStartup" | "InternetOpenA" | "InternetOpenW" => Some("networking"),
        "execve" | "system" | "CreateProcessA" | "CreateProcessW" | "posix_spawn" => Some("process_creation"),
        _ => None,
    }
}
pub fn annotate(report: &mut Value) {
    let imports: Vec<_> = report["imports"].as_array().into_iter().flatten().filter_map(|item| {
        let name = item.as_str().or_else(|| item["name"].as_str())?;
        Some(json!({"name":name,"category":category(name)?,"library":item.get("library")}))
    }).collect();
    let mut debug = Vec::new();
    let mut packer = Vec::new();
    for key in ["sections","segments"] {
        for region in report[key].as_array().into_iter().flatten() {
            let name = region["name"].as_str().unwrap_or("");
            if name.starts_with(".debug") || name.starts_with(".zdebug") || name == "__DWARF" || name == ".stab" {
                debug.push(name.to_owned());
            }
            if matches!(name,"UPX0"|"UPX1"|"UPX2"|".UPX0"|".UPX1"|".aspack"|".adata") {
                packer.push(name.to_owned());
            }
        }
    }
    report["indicators"] = json!({"categorized_imports":imports,"debug_region_names":debug,"possible_packer_region_names":packer});
    if let Some(slices) = report["slices"].as_array_mut() {
        for slice in slices {
            if let Some(a) = slice.get_mut("analysis") { annotate(a); }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn categories_and_regions() {
        let mut r = json!({"imports":["_dlopen",{"name":"VirtualProtect","library":"kernel32.dll"},"unknown"],"sections":[{"name":".debug_info"},{"name":"UPX0"}]});
        annotate(&mut r);
        assert_eq!(r["indicators"]["categorized_imports"].as_array().unwrap().len(),2);
        assert_eq!(r["indicators"]["debug_region_names"][0],".debug_info");
        assert_eq!(r["indicators"]["possible_packer_region_names"][0],"UPX0");
    }
}
