//! Pruebas de integración del binario.

use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_coli-getty")
}

#[test]
fn help_mentions_tty_and_login() {
    let output = Command::new(binary())
        .arg("--help")
        .output()
        .expect("ejecutar --help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("--tty"));
    assert!(stdout.contains("--login"));
}

#[test]
fn check_rejects_a_non_tty() {
    let output = Command::new(binary())
        .args(["--check", "--tty", "/dev/null", "--login", "/bin/sh"])
        .output()
        .expect("ejecutar --check");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no es una terminal"));
}
