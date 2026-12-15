//! Verificación de la contraseña tecleada contra el hash almacenado.
//!
//! Espejo de `verify_pwd_hash` (`passverify.c`): reglas de vacío y de
//! cuenta bloqueada primero, `crypt_r` después, y comparación en tiempo
//! constante al final. La única simplificación frente al C es no
//! reimplementar los algoritmos internos heredados (md5/bigcrypt de
//! PAM): `libcrypt` del sistema (libxcrypt) ya entiende `$1$`, `$5$`,
//! `$6$`, `$2b$`, `$y$`…, que son los formatos que genera Ubuntu.

use crate::sys;

/// ¿La contraseña `password` coincide con el `stored_hash`?
///
/// Reglas, en el orden del C:
///
/// 1. contraseña vacía con `nonull` → no (aunque el hash sea de "").
/// 2. hash vacío → sí solo si la contraseña está vacía y `nullok`.
/// 3. hash que empieza por `!` o `*` → no (cuenta bloqueada/deshabilitada).
/// 4. en cualquier otro caso, `crypt_r(password, hash)` en tiempo
///    constante; si `crypt_r` falla, no.
///
/// El hash llega como bytes de shadow y la contraseña como bytes del
/// pipe; ninguno pasa por `String`, así que un byte arbitrario no rompe
/// nada: si no cabe en un `CString`, `sys::crypt_r` devuelve `None`.
pub fn verify_password(password: &[u8], stored_hash: &[u8], nullok: bool) -> bool {
    let hash = strip_hpux_aging(stored_hash);
    if password.is_empty() && !nullok {
        return false;
    }
    if hash.is_empty() {
        return password.is_empty() && nullok;
    }
    if hash[0] == b'*' || hash[0] == b'!' {
        return false;
    }
    let Some(computed) = sys::crypt_r(password, hash) else {
        return false;
    };
    consttime_eq(computed.as_slice(), hash)
}

/// Recorta el campo de envejecimiento estilo HP-UX, como el C: si el
/// hash no empieza por `$` y mide más de 13, se corta en el primer byte
/// a partir de la posición 13 que no sea `[A-Za-z0-9./]`.
pub fn strip_hpux_aging(hash: &[u8]) -> &[u8] {
    if hash.len() <= 13 || hash.first() == Some(&b'$') {
        return hash;
    }
    match hash[13..]
        .iter()
        .position(|byte| !is_hpux_aging_char(*byte))
    {
        Some(offset) => &hash[..13 + offset],
        None => hash,
    }
}

fn is_hpux_aging_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'/'
}

/// Igualdad en tiempo constante, espejo de `pam_consttime_streq`.
///
/// Recorre siempre el primer argumento (el hash recién calculado) y
/// acumula las diferencias sin salir temprano; la diferencia de
/// longitudes entra en el acumulador, así que prefijos válidos con
/// longitudes distintas tampoco pasan.
pub fn consttime_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u32;
    for (index, byte) in a.iter().enumerate() {
        diff |= u32::from(*byte ^ b.get(index).copied().unwrap_or(0));
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use crate::sys;

    use super::*;

    const HASH: &[u8] = b"$6$coli$ejemplo";

    #[test]
    fn empty_password_rules() {
        // Vacía con nonull: no, aunque el hash almacenado también sea
        // el de una contraseña vacía.
        assert!(!verify_password(b"", HASH, false));
        assert!(!verify_password(b"", b"", false));
        // Hash vacío con nullok: solo pasa la contraseña vacía.
        assert!(verify_password(b"", b"", true));
        assert!(!verify_password(b"coli", b"", true));
        assert!(!verify_password(b"coli", b"", false));
    }

    #[test]
    fn locked_accounts_never_match() {
        let hashes: &[&[u8]] = &[b"*", b"!", b"!*", b"!$6$sal$hash", b"*LK*"];
        for hash in hashes {
            assert!(!verify_password(b"coli", hash, true), "{hash:?}");
            assert!(!verify_password(b"", hash, true), "{hash:?}");
        }
    }

    #[test]
    fn consttime_eq_semantics() {
        assert!(consttime_eq(b"", b""));
        assert!(consttime_eq(b"coli", b"coli"));
        assert!(consttime_eq(&[0u8, 255], &[0, 255]));
        assert!(!consttime_eq(b"coli", b"colibrr"));
        assert!(!consttime_eq(b"coli", b"colibr"));
        assert!(!consttime_eq(b"colibr", b"coli"));
        assert!(!consttime_eq(b"", b"x"));
        assert!(!consttime_eq(b"x", b""));
        assert!(!consttime_eq(&[0u8], &[0, 0]));
    }

    #[test]
    fn strips_hpux_aging_field() {
        // DES clasico de 13 caracteres: intacto.
        assert_eq!(strip_hpux_aging(b"ab12cd34ef56."), b"ab12cd34ef56.");
        // Con sufijo invalido a partir del byte 13: corta ahi.
        assert_eq!(strip_hpux_aging(b"ab12cd34ef56.xyz!"), b"ab12cd34ef56.xyz");
        assert_eq!(strip_hpux_aging(b"ab12cd34ef56.+"), b"ab12cd34ef56.");
        // Los hash modulares ($...) nunca se recortan.
        assert_eq!(
            strip_hpux_aging(b"$6$rounds=5000$sal$+hash"),
            b"$6$rounds=5000$sal$+hash"
        );
        assert_eq!(strip_hpux_aging(b""), b"");
        assert_eq!(strip_hpux_aging(b"!$6$sal"), b"!$6$sal");
    }

    /// Solo en Linux el `crypt_r` real puede responder; fuera de Linux
    /// `sys` es un stub que devuelve `None` y esto se prueba en el servidor.
    #[cfg(target_os = "linux")]
    #[test]
    fn crypt_r_round_trip_on_linux() {
        let computed = sys::crypt_r(b"coli", b"$6$coli$")
            .expect("crypt_r deberia responder en el servidor");
        assert!(computed.as_slice().starts_with(b"$6$coli$"));
        assert!(verify_password(b"coli", computed.as_slice(), false));
        assert!(!verify_password(b"wrong", computed.as_slice(), false));
        assert!(!verify_password(b"", computed.as_slice(), false));
    }
}
