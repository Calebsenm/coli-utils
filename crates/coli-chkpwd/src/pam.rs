//! Códigos de salida del helper: son los códigos PAM que `pam_unix`
//! devuelve tal cual tras esperar al hijo (`WEXITSTATUS`).
//!
//! Ojo con el número tramposo: en Linux-PAM `PAM_SYSTEM_ERR` vale **4** y
//! `PAM_SERVICE_ERR` vale 3. El C de `unix_chkpwd` devuelve
//! `PAM_SYSTEM_ERR` ante mal uso, así que el binario sale con 4, no con 3.
//! Los tests de este módulo fijan los números para que nadie lo "corrija"
//! a 3 por intuición.

use std::process::ExitCode;

/// Código PAM que este helper puede devolver como estado de salida.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PamCode {
    /// `PAM_SUCCESS`: contraseña correcta o cuenta sin problema.
    Success = 0,
    /// `PAM_SYSTEM_ERR`: mal uso (argc incorrecto, stdin es TTY, opción
    /// desconocida). El C sale con este código, que vale 4.
    SystemErr = 4,
    /// `PAM_AUTH_ERR`: contraseña incorrecta, vacía con `nonull`, cuenta
    /// bloqueada (`!`/`*`) o no se pudieron soltar los privilegios.
    AuthErr = 7,
    /// `PAM_AUTHINFO_UNAVAIL`: no se pudo obtener el hash (usuario
    /// desconocido o entrada de shadow ausente).
    AuthInfoUnavail = 9,
    /// `PAM_USER_UNKNOWN`: solo lo devuelve `chkexpiry` cuando el usuario
    /// no existe en `/etc/passwd`. En verificación se traduce a 9.
    UserUnknown = 10,
    /// `PAM_NEW_AUTHTOK_REQD`: hay que cambiar la contraseña (expirada o
    /// con `sp_lstchg == 0`). Solo en `chkexpiry`.
    NewAuthtokReqd = 12,
    /// `PAM_ACCT_EXPIRED`: la cuenta expiró (`sp_expire`). Solo en
    /// `chkexpiry`.
    AcctExpired = 13,
    /// `PAM_AUTHTOK_ERR`: el último cambio fue hace menos de `sp_min`
    /// días. Solo en `chkexpiry`.
    AuthtokErr = 20,
    /// `PAM_AUTHTOK_EXPIRED`: pasó `sp_max + sp_inact` sin cambiar la
    /// contraseña. Solo en `chkexpiry`.
    AuthtokExpired = 27,
}

impl PamCode {
    /// Convierte el código en el `ExitCode` del proceso, sin imprimir nada.
    pub fn exit_code(self) -> ExitCode {
        ExitCode::from(self as u8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_linux_pam_values() {
        // Tabla de <security/_pam_types.h> (Linux-PAM 1.7).
        let expected = [
            (PamCode::Success, 0u8),
            (PamCode::SystemErr, 4),
            (PamCode::AuthErr, 7),
            (PamCode::AuthInfoUnavail, 9),
            (PamCode::UserUnknown, 10),
            (PamCode::NewAuthtokReqd, 12),
            (PamCode::AcctExpired, 13),
            (PamCode::AuthtokErr, 20),
            (PamCode::AuthtokExpired, 27),
        ];
        for (code, value) in expected {
            assert_eq!(code as u8, value, "{code:?}");
        }
    }

    #[test]
    fn system_err_is_not_service_err() {
        // El 3 es PAM_SERVICE_ERR: devolverlo sería un contrato distinto.
        assert_eq!(PamCode::SystemErr as u8, 4);
        assert_ne!(PamCode::SystemErr as u8, 3);
    }
}
