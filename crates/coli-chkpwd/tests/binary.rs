//! Pruebas de integración del binario tal como lo ve `pam_unix`:
//! proceso aparte, contraseña por stdin, resultado por exit code.
//!
//! No hay prueba de `argc` incorrecto ni de stdin TTY en esta suite:
//! el argc lo cubren los tests unitarios de `cli`, y el camino TTY
//! (mensaje + 10 s) no se prueba aquí a propósito: necesitaría un pty
//! y ralentizaría la suite. Las pruebas
//! de contraseña correcta/incorrecta necesitan un usuario real del
//! servidor con su hash y viven en el guion de VM (ver README), no aquí.

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_unix_chkpwd")
}

fn run_as_pam_unix(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(binary())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("ejecutar unix_chkpwd");
    child
        .stdin
        .as_mut()
        .expect("stdin del hijo")
        .write_all(stdin_bytes)
        .expect("escribir la contraseña en el pipe");
    // Cerrar el pipe es lo que avisa EOF al helper, como hace pam_unix.
    drop(child.stdin.take());
    child.wait_with_output().expect("esperar al helper")
}

#[test]
fn unknown_option_exits_system_err_silently() {
    let output = run_as_pam_unix(&["coli", "basura"], b"coli\0");
    // PAM_SYSTEM_ERR vale 4, no 3 (ver pam.rs).
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty(), "sin stdout fuera de chkexpiry");
    assert!(output.stderr.is_empty(), "sin stderr con argc correcto");
}

#[test]
fn unknown_user_verify_exits_authinfo_unavail() {
    let output = run_as_pam_unix(&["coli-no-such-user-xyz", "nonull"], b"secreto\0");
    assert_eq!(output.status.code(), Some(9));
    assert!(output.stdout.is_empty());
}

#[test]
fn unknown_user_chkexpiry_prints_minus_one_and_exits_user_unknown() {
    let output = run_as_pam_unix(&["coli-no-such-user-xyz", "chkexpiry"], b"");
    assert_eq!(output.status.code(), Some(10));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "-1\n");
}
