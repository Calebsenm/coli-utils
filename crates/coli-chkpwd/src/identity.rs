//! Identidad del llamante y drop permanente de privilegios.
//!
//! Este binario es setgid `shadow` (y lo ejecuta `pam_unix` tras
//! `setuid(0)` en el hijo, así que al arrancar el uid real suele ser 0).
//! Si el uid real **no** es 0, solo puede verificar su propia contraseña:
//! el nombre del uid real debe coincidir con el usuario pedido. Si no
//! coincide, el C suelta para siempre el grupo y el usuario efectivos
//! (`setregid`/`setreuid`) y comprueba que no puede recuperarlos; si
//! pudiera, falla con `PAM_AUTH_ERR`. Esta secuencia es espejo del C y
//! va antes de mirar la opción (`chkexpiry` incluido).

use std::io;

use crate::{pam::PamCode, shadow, sys};

/// Garantiza que el llamante puede pedir la verificación de `requested`.
///
/// - uid real 0: sin restricción (es el caso normal vía `pam_unix`).
/// - uid real = dueño del nombre pedido: sin tocar privilegios.
/// - cualquier otro caso (otro nombre o uid sin nombre): suelta los
///   privilegios guardados y verifica que no vuelven.
///
/// # Errors
///
/// [`PamCode::AuthErr`] si no puede soltarlos o podría recuperarlos.
pub fn enforce_caller(requested: &[u8]) -> Result<(), PamCode> {
    let ruid = sys::real_uid();
    if ruid == 0 {
        return Ok(());
    }
    let caller_name = shadow::username_for_uid(ruid);
    if !must_drop(caller_name.as_deref(), requested) {
        return Ok(());
    }
    drop_saved_privileges(ruid).map_err(|_| PamCode::AuthErr)
}

/// ¿Hay que soltar privilegios? Solo si el nombre del uid real no es
/// exactamente el usuario pedido (incluido «uid sin nombre»).
fn must_drop(caller_name: Option<&[u8]>, requested: &[u8]) -> bool {
    caller_name != Some(requested)
}

/// Secuencia del C: `setregid(rgid, rgid)`, `setreuid(ruid, ruid)` y
/// comprobación de que `setegid(egid)`/`seteuid(euid)` ya no funcionan.
fn drop_saved_privileges(ruid: u32) -> io::Result<()> {
    let rgid = sys::real_gid();
    let euid = sys::effective_uid();
    let egid = sys::effective_gid();

    if rgid != egid {
        sys::setregid(rgid, rgid)?;
    }
    if ruid != euid {
        sys::setreuid(ruid, ruid)?;
    }
    if rgid != egid && sys::setegid(egid).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "se pudo recuperar el egid guardado",
        ));
    }
    if ruid != euid && sys::seteuid(euid).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "se pudo recuperar el euid guardado",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_unless_names_match() {
        assert!(!must_drop(Some(b"coli"), b"coli"));
        assert!(must_drop(Some(b"coli"), b"root"));
        assert!(must_drop(Some(b"root"), b"coli"));
        // uid real sin entrada en passwd: también se suelta, como el C
        // (`getuidname` devuelve NULL y entra en la rama de drop).
        assert!(must_drop(None, b"coli"));
        assert!(must_drop(None, b""));
    }
}
