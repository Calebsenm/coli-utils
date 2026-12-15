//! Argumentos del helper: parseo manual, sin clap.
//!
//! El protocolo con `pam_unix` exige exactamente dos argumentos
//! (`usuario` y opción) y silencio total: un parser con `--help` o
//! mensajes de error rompería el contrato. Además el orden importa: el
//! C valida la opción **después** de soltar privilegios, así que aquí la
//! opción desconocida se representa como `None` y la decide `app.rs` en
//! su sitio, no el parser.

use std::ffi::OsString;

use crate::pam::PamCode;

/// Modo de ejecución ya validado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Verificar una contraseña; `nullok` permite contraseña vacía.
    Verify {
        /// `true` si la opción fue `nullok`, `false` si fue `nonull`.
        nullok: bool,
    },
    /// Solo consultar expiración e imprimir días restantes.
    CheckExpiry,
}

/// Parte `argv` en `(usuario, opción)`, ambos en bytes tal como llegaron.
///
/// Devuelve [`PamCode::SystemErr`] si el número de argumentos no es
/// exactamente 3 (programa + 2). Los nombres de usuario se tratan como
/// bytes para no rechazar entradas no UTF-8: NSS decidirá si existen.
pub fn split_args(args: Vec<OsString>) -> Result<(Vec<u8>, Vec<u8>), PamCode> {
    if args.len() != 3 {
        return Err(PamCode::SystemErr);
    }
    let mut iter = args.into_iter();
    let _program = iter.next();
    let Some(user) = iter.next() else {
        return Err(PamCode::SystemErr);
    };
    let Some(option) = iter.next() else {
        return Err(PamCode::SystemErr);
    };
    Ok((os_to_bytes(user), os_to_bytes(option)))
}

/// Traduce la opción al modo pedido; `None` si no se reconoce.
///
/// Quien llama decide el código de salida: la misma opción inválida vale
/// igual antes o después del drop de privilegios, pero el C ordena el
/// drop primero y esa secuencia vive en `app.rs`.
pub fn parse_option(option: &[u8]) -> Option<Mode> {
    match option {
        b"chkexpiry" => Some(Mode::CheckExpiry),
        b"nullok" => Some(Mode::Verify { nullok: true }),
        b"nonull" => Some(Mode::Verify { nullok: false }),
        _ => None,
    }
}

#[cfg(unix)]
fn os_to_bytes(arg: OsString) -> Vec<u8> {
    use std::os::unix::ffi::OsStringExt;

    arg.into_vec()
}

#[cfg(not(unix))]
fn os_to_bytes(arg: OsString) -> Vec<u8> {
    arg.to_string_lossy().into_owned().into_bytes()
}

#[cfg(test)]
mod tests {
    use crate::pam::PamCode;

    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn splits_user_and_option() {
        let (user, option) =
            split_args(args(&["unix_chkpwd", "coli", "nonull"])).expect("tres argumentos");
        assert_eq!(user, b"coli");
        assert_eq!(option, b"nonull");
    }

    #[test]
    fn rejects_any_other_argc() {
        for values in [
            &[][..],
            &["unix_chkpwd"][..],
            &["unix_chkpwd", "coli"][..],
            &["unix_chkpwd", "coli", "nonull", "extra"][..],
        ] {
            assert_eq!(
                split_args(args(values)),
                Err(PamCode::SystemErr),
                "argc de {} argumentos",
                values.len()
            );
        }
    }

    #[test]
    fn parses_known_options() {
        assert_eq!(parse_option(b"nullok"), Some(Mode::Verify { nullok: true }));
        assert_eq!(
            parse_option(b"nonull"),
            Some(Mode::Verify { nullok: false })
        );
        assert_eq!(parse_option(b"chkexpiry"), Some(Mode::CheckExpiry));
    }

    #[test]
    fn rejects_unknown_options() {
        assert_eq!(parse_option(b""), None);
        assert_eq!(parse_option(b"help"), None);
        assert_eq!(parse_option(b"--help"), None);
        assert_eq!(parse_option(b"NULLok"), None);
        assert_eq!(parse_option(b"nullok "), None);
    }
}
