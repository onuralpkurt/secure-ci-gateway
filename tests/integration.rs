use std::{fs, process::Command};
fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_scg"))
        .args(args)
        .output()
        .expect("run scg")
}
#[test]
fn synthetic_corpus_has_expected_confusion_matrix() {
    let o = run(&["benchmark", "--corpus", "benchmarks/corpus.json"]);
    assert!(o.status.success());
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(s.contains("TP=5 FP=0 TN=5 FN=0"), "{s}");
}
#[test]
fn demo_signs_audit_and_rolls_back() {
    let d = "target/test-signed-demo";
    let _ = fs::remove_dir_all(d);
    let o = run(&["demo", "--state", d]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(fs::read_to_string(format!("{d}/audit.jsonl"))
        .unwrap()
        .contains("signature"));
}
#[test]
fn tampered_audit_is_rejected() {
    let d = "target/test-tamper";
    let _ = fs::remove_dir_all(d);
    assert!(run(&["demo", "--state", d]).status.success());
    let p = format!("{d}/audit.jsonl");
    let s = fs::read_to_string(&p)
        .unwrap()
        .replace("accepted", "forged!");
    fs::write(&p, s).unwrap();
    let o = run(&[
        "verify",
        "--audit",
        &p,
        "--public-key",
        &format!("{d}/demo.pk"),
    ]);
    assert!(!o.status.success());
}
#[test]
fn scan_writes_sarif_and_blocks_attack() {
    let d = "target/test-sarif";
    let _ = fs::remove_dir_all(d);
    let k = format!("{d}/key.sk");
    let p = format!("{d}/key.pk");
    assert!(run(&["keygen", "--private", &k, "--public", &p])
        .status
        .success());
    let s = format!("{d}/findings.sarif");
    let o = run(&[
        "scan",
        "examples/attack.json",
        "--state",
        d,
        "--strict",
        "--signing-key",
        &k,
        "--sarif",
        &s,
    ]);
    assert!(!o.status.success());
    let v: serde_json::Value = serde_json::from_slice(&fs::read(s).unwrap()).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert!(v["runs"][0]["results"].as_array().unwrap().len() >= 2);
}
