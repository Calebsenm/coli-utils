//! Orquestación: el orden de los chequeos es parte del contrato y es
//! el mismo que el `main` del C, a propósito:
//!
//! 1. `argc != 3` o stdin es una TTY → mensaje, `sleep(10)`, sale 4.
//! 2. Si el uid real no es 0, se verifica la identidad y, si hace
//!    falta, se sueltan privilegios para siempre (`identity`).
//! 3. Recién entonces se mira la opción: `chkexpiry` imprime días y
//!    sale con su código; `nullok`/`nonull` verifican la contraseña
//!    del pipe; otra cosa sale 4 sin dormir.
//!
//! Salvo `chkexpiry`, el binario no escribe nada en stdout ni en
//! stderr: `pam_unix` se queda solo con el código de salida.

use std::ffi::OsString;
use std::io::{self, Write};
use std::time::Duration;

use crate::{
    cli::{self, Mode},
    expiry, identity,
    pam::PamCode,
    password,
    shadow::{self, LookupError},
    sys, verify,
};

/// Ejecuta el protocolo completo. Nunca entra en pánico: todo camino
/// termina en un [`PamCode`].
pub fn run(args: Vec<OsString>) -> PamCode {
    if args.len() != 3 || sys::is_stdin_tty() {
        report_misuse();
        return PamCode::SystemErr;
    }
    // split_args solo devuelve SystemErr (argc), y el argc ya pasó el
    // chequeo de arriba, así que este camino es inalcanzable hoy.
    let Ok(parts) = cli::split_args(args) else {
        return PamCode::SystemErr;
    };
    let (user, option) = parts;
    if let Err(code) = identity::enforce_caller(&user) {
        return code;
    }
    match cli::parse_option(&option) {
        Some(Mode::CheckExpiry) => check_expiry(&user),
        Some(Mode::Verify { nullok }) => verify(&user, nullok),
        None => PamCode::SystemErr,
    }
}

/// Mal uso a las claras (argc/TTY): el C avisa por stderr y duerme 10 s
/// «para desalentar al usuario». Se replica por fidelidad; la opción
/// desconocida con argc correcto no duerme, como en el C.
fn report_misuse() {
    // Nada de `eprint!`: ese macro entra en pánico si stderr está roto
    // y un setgid no debe morir por una señal en el camino de mal uso.
    let mut stderr = io::stderr().lock();
    let _ignored = write!(
        stderr,
        "This binary is not designed for running in this way\n\
         -- the system administrator has been informed\n"
    );
    let _ignored = stderr.flush();
    std::thread::sleep(Duration::from_secs(10));
}

/// Modo verificación: lee la contraseña del pipe y la compara.
fn verify(user: &[u8], nullok: bool) -> PamCode {
    let mut stdin = password::StdinReader;
    let typed_password = password::read_password(&mut stdin);
    match shadow::lookup_account(user) {
        // Usuario desconocido y shadow ausente salen igual (9): es el
        // mapeo que hace el `main` del C vía PAM_USER_UNKNOWN.
        Err(LookupError::UserUnknown | LookupError::ShadowUnavailable) => PamCode::AuthInfoUnavail,
        Ok(account) => {
            if verify::verify_password(typed_password.as_slice(), account.hash.as_slice(), nullok) {
                PamCode::Success
            } else {
                PamCode::AuthErr
            }
        }
    }
    // `typed_password` y `account.hash` se borran aquí al salir (Drop).
}

/// Modo `chkexpiry`: imprime siempre el número de días y sale con el
/// código que corresponda, aunque la consulta falle (imprime -1).
fn check_expiry(user: &[u8]) -> PamCode {
    match shadow::lookup_account(user) {
        Err(LookupError::UserUnknown) => {
            print_days_left(-1);
            PamCode::UserUnknown
        }
        Err(LookupError::ShadowUnavailable) => {
            print_days_left(-1);
            PamCode::AuthInfoUnavail
        }
        Ok(account) => match &account.expiry {
            // Sin entrada de shadow no hay política que evaluar: el C
            // imprime -1 y devuelve éxito.
            None => {
                print_days_left(-1);
                PamCode::Success
            }
            Some(entry) => {
                let outcome = expiry::evaluate(entry, expiry::today_days_now());
                print_days_left(outcome.days_left);
                outcome.code
            }
        },
    }
}

/// Único sitio donde el helper «habla»: una línea con el número.
///
/// Se ignora el error de escritura a propósito: si el padre ya cerró el
/// pipe, el código de salida manda y un `println!` panicaría sobre un
/// pipe roto (con `panic = "abort"` sería una señal, no un código PAM).
fn print_days_left(days_left: i64) {
    let mut stdout = io::stdout().lock();
    let _ignored = writeln!(stdout, "{days_left}");
    let _ignored = stdout.flush();
}
