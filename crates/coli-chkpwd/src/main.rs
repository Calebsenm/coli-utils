//! `unix_chkpwd` de ColiOS: sustituto en Rust del helper setgid que
//! `pam_unix` ejecuta para no tocar `/etc/shadow` desde el proceso
//! llamante.
//!
//! Contrato (espejo de `unix_chkpwd.c` de Linux-PAM):
//!
//! ```text
//! pam_unix ──fork+execve──▶ unix_chkpwd <usuario> <nonull|nullok|chkexpiry>
//!    │          stdin: contraseña + NUL        stdout: solo en chkexpiry
//!    └────────── código de salida ───────────── (0, 4, 7, 9, 10, 12, 13…)
//! ```
//!
//! Sin `unwrap` ni mensajes fuera del mal uso explícito del C: este
//! binario corre con privilegios (`root:shadow 2755`) y su única salida
//! de verdad es el código PAM. La estructura sigue el molde de
//! `coli-getty`: módulos pequeños y testeables, y todo el `unsafe`
//! confinado a `sys`.

mod app;
mod cli;
mod expiry;
mod identity;
mod pam;
mod password;
mod secret;
mod shadow;
#[allow(unsafe_code)]
mod sys;
mod verify;

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    app::run(args).exit_code()
}
