//! Integración del binario `coli` sin red: ayuda, lista vacía y
//! rechazo de especificaciones que no son de GitHub.
//!
//! La instalación real desde GitHub se prueba a mano en el servidor
//! (`coli install github:owner/repo[@versión]` necesita red).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("coli-pkg-it-{test}-{}", std::process::id()));
    let _ignored = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("crear temp dir");
    dir
}

fn run(prefix: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_coli"))
        .env("COLI_PREFIX", prefix)
        .args(args)
        .output()
        .expect("ejecutar coli")
}

#[test]
fn help_lists_the_three_commands() {
    let dir = temp_dir("help");
    let out = run(&dir.join("prefix"), &["--help"]);
    assert!(out.status.success(), "help falló: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    for command in ["install", "remove", "list"] {
        assert!(stdout.contains(command), "help sin {command}: {stdout}");
    }
    let _ignored = std::fs::remove_dir_all(&dir);
}

#[test]
fn list_empty_and_remove_missing_fails() {
    let dir = temp_dir("empty");
    let prefix = dir.join("prefix");

    let out = run(&prefix, &["list"]);
    assert!(out.status.success(), "list falló: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).trim().is_empty());

    let out = run(&prefix, &["remove", "kibi"]);
    assert!(!out.status.success(), "remove sin registro debe fallar");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no instalado"),
        "stderr sin esperado: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ignored = std::fs::remove_dir_all(&dir);
}

#[test]
fn install_rejects_non_github_specs() {
    let dir = temp_dir("badspec");
    let prefix = dir.join("prefix");

    for spec in ["kibi", "./paquete.tar.gz", "owner/repo"] {
        let out = run(&prefix, &["--yes", "install", spec]);
        assert!(!out.status.success(), "install {spec} debió fallar");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("GitHub inválida"),
            "stderr sin esperado para {spec}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!prefix.join("bin").exists());

    let _ignored = std::fs::remove_dir_all(&dir);
}
