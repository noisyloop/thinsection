use std::process::Command;
#[test]
fn native_executable_json() {
    let exe = env!("CARGO_BIN_EXE_thinsection");
    let output = Command::new(exe).arg(exe).output().unwrap();
    assert!(output.status.success(), "{:?}",output.stderr);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"],2);
    assert_eq!(report["sha256"].as_str().unwrap().len(),64);
    assert!(report["findings"].is_array());
}
#[test]
fn native_executable_text() {
    let exe = env!("CARGO_BIN_EXE_thinsection");
    let output = Command::new(exe).args(["scan",exe]).output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout).unwrap().contains("FINDINGS"));
}
#[test]
fn invalid_format() {
    let exe = env!("CARGO_BIN_EXE_thinsection");
    let output = Command::new(exe).args(["scan",exe,"--format","invalid"]).output().unwrap();
    assert_eq!(output.status.code(),Some(1));
}
