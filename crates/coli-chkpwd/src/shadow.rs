//! Acceso a la cuenta del usuario: `/etc/passwd` y, si el campo de
//! contraseña es `x`, `/etc/shadow` vía NSS (`getpwnam_r`/`getspnam_r`).
//!
//! Este módulo contiene la lógica segura (qué hacer con cada entrada);
//! el FFI vive en `sys`. Devuelve la cuenta ya digerida: el hash como
//! [`SecretBytes`] y, si había entrada de shadow, los campos de
//! expiración. Los dos errores preservan la distinción del C porque
//! `chkexpiry` los mapea a códigos distintos (10 y 9) mientras que la
//! verificación los colapsa a 9 en `app.rs`.

use crate::{expiry::ExpiryData, secret::SecretBytes, sys};

/// Fallo al obtener la información de la cuenta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// El usuario no existe en el backend de passwd (o NSS falló al
    /// resolverlo). En el C: `get_account_info` → `PAM_USER_UNKNOWN`.
    UserUnknown,
    /// El campo de passwd marca shadow (`x` o `##usuario`) pero no hay
    /// entrada en shadow. En el C: `PAM_AUTHINFO_UNAVAIL`.
    ShadowUnavailable,
}

/// Cuenta resuelta: hash secreto y política de expiración si la hay.
pub struct Account {
    /// Hash almacenado: el de shadow si la cuenta está shadowed; en caso
    /// contrario, el campo de contraseña de passwd tal cual.
    pub hash: SecretBytes,
    /// Campos `sp_*` de expiración; `None` si no hay entrada de shadow
    /// (en `chkexpiry` eso imprime `-1` y sale éxito, como el C).
    pub expiry: Option<ExpiryData>,
}

/// Resuelve la cuenta completa de `user`.
///
/// # Errors
///
/// - [`LookupError::UserUnknown`] si NSS no encuentra al usuario.
/// - [`LookupError::ShadowUnavailable`] si está shadowed pero shadow no
///   devuelve entrada (o devuelve `sp_pwdp` nulo).
pub fn lookup_account(user: &[u8]) -> Result<Account, LookupError> {
    let passwd = sys::lookup_passwd_by_name(user).ok_or(LookupError::UserUnknown)?;
    if is_shadowed(&passwd.name, passwd.passwd.as_slice()) {
        let shadow = sys::lookup_shadow_by_name(user).ok_or(LookupError::ShadowUnavailable)?;
        Ok(Account {
            hash: shadow.hash,
            expiry: Some(ExpiryData {
                last_change: shadow.last_change,
                min_days: shadow.min_days,
                max_days: shadow.max_days,
                warn_days: shadow.warn_days,
                inactive_days: shadow.inactive_days,
                expire_days: shadow.expire_days,
            }),
        })
    } else {
        Ok(Account {
            hash: passwd.passwd,
            expiry: None,
        })
    }
}

/// Nombre del usuario dueño de `uid`, para el chequeo de identidad.
/// `None` si el uid no tiene entrada (el C trata ese caso como mismatch).
pub fn username_for_uid(uid: u32) -> Option<Vec<u8>> {
    sys::lookup_passwd_name_by_uid(uid)
}

/// Espejo de `is_pwd_shadowed` (`passverify.c`): el campo es `x`, o es
/// la marca `##<nombre>` usada por algunos backends NSS.
fn is_shadowed(name: &[u8], passwd_field: &[u8]) -> bool {
    passwd_field == b"x"
        || (passwd_field.len() >= 2 && &passwd_field[..2] == b"##" && &passwd_field[2..] == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_shadowed_fields() {
        assert!(is_shadowed(b"coli", b"x"));
        assert!(is_shadowed(b"coli", b"##coli"));
        assert!(!is_shadowed(b"coli", b"##root"));
        assert!(!is_shadowed(b"coli", b"$6$sal$hash"));
        assert!(!is_shadowed(b"coli", b""));
        assert!(!is_shadowed(b"coli", b"!"));
        assert!(!is_shadowed(b"coli", b"#"));
        assert!(!is_shadowed(b"coli", b"x$6$sal$hash"));
    }
}
