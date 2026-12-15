//! Cálculo de expiración de cuenta/contraseña para el modo `chkexpiry`.
//!
//! Espejo fiel de `check_shadow_expiry` (`passverify.c` de Linux-PAM),
//! incluidas sus quirks: la ventana de aviso se evalúa antes que `sp_min`,
//! así que un cambio demasiado reciente puede devolver `PAM_AUTHTOK_ERR`
//! conservando los días de aviso ya calculados.
//!
//! Todo es puro: `today_days` entra como parámetro y los tests fijan la
//! fecha. En producción lo calcula [`today_days_now`].

use std::time::{SystemTime, UNIX_EPOCH};

use crate::pam::PamCode;

/// Segundos de un día, como hace el C (`time(NULL) / 86400`).
const SECONDS_PER_DAY: i64 = 60 * 60 * 24;

/// Días que pide la política de aging de un usuario (campos `sp_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiryData {
    /// `sp_lstchg`: día del último cambio (0 = cambiar ya, <0 = desactivado).
    pub last_change: i64,
    /// `sp_min`: días mínimos entre cambios.
    pub min_days: i64,
    /// `sp_max`: días máximos de validez (<0 = sin caducidad).
    pub max_days: i64,
    /// `sp_warn`: días de aviso antes de expirar.
    pub warn_days: i64,
    /// `sp_inact`: días extra tras `sp_max` antes de bloquear (<0 = sin
    /// bloqueo por inactividad).
    pub inactive_days: i64,
    /// `sp_expire`: día en que expira la cuenta (<0 = nunca).
    pub expire_days: i64,
}

/// Resultado de la evaluación: código PAM + días restantes para el padre.
///
/// `days_left == -1` significa «sin información / sin aviso», que es lo
/// que el C imprime por defecto. El padre (`pam_unix_acct`) usa el 0 para
/// distinguir «expirada hoy» según el código devuelto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiryOutcome {
    /// Código PAM que debe devolver el helper.
    pub code: PamCode,
    /// Número que `chkexpiry` imprime en stdout.
    pub days_left: i64,
}

/// Evalúa la política de expiración para `today_days` (días desde epoch).
///
/// Orden de chequeos, idéntico al C:
///
/// 1. cuenta expirada (`sp_expire`),
/// 2. cambio obligatorio (`sp_lstchg == 0`, imprime 0),
/// 3. aging desactivado (`sp_lstchg < 0`) o cambio en el futuro,
/// 4. bloqueo por inactividad (`sp_max + sp_inact`, imprime días
///    negativos restantes),
/// 5. contraseña expirada (`sp_max`, imprime -1),
/// 6. ventana de aviso (`sp_warn`, imprime días restantes),
/// 7. cambio demasiado reciente (`sp_min`, `PAM_AUTHTOK_ERR`).
pub fn evaluate(entry: &ExpiryData, today_days: i64) -> ExpiryOutcome {
    let mut days_left: i64 = -1;

    if entry.expire_days >= 0 && today_days >= entry.expire_days {
        return ExpiryOutcome {
            code: PamCode::AcctExpired,
            days_left,
        };
    }
    if entry.last_change == 0 {
        return ExpiryOutcome {
            code: PamCode::NewAuthtokReqd,
            days_left: 0,
        };
    }
    if entry.last_change < 0 || today_days < entry.last_change {
        return ExpiryOutcome {
            code: PamCode::Success,
            days_left,
        };
    }

    let passed = today_days - entry.last_change;
    if entry.max_days >= 0 {
        if entry.inactive_days >= 0 {
            // El C satura en LONG_MAX si la suma desborda; aquí igual.
            let inactivity_limit = entry.max_days.saturating_add(entry.inactive_days);
            if passed >= inactivity_limit {
                return ExpiryOutcome {
                    code: PamCode::AuthtokExpired,
                    days_left: inactivity_limit - passed,
                };
            }
        }
        if passed >= entry.max_days {
            return ExpiryOutcome {
                code: PamCode::NewAuthtokReqd,
                days_left,
            };
        }
        if entry.warn_days > 0 {
            // Quirk del C: si warn > max, el arranque de ventana es -1 y
            // `passed >= -1` siempre cumple, así que se imprime
            // `max - passed` aunque falte mucho. Se replica tal cual.
            let warn_start = if entry.warn_days > entry.max_days {
                -1
            } else {
                entry.max_days - entry.warn_days
            };
            if passed >= warn_start {
                days_left = entry.max_days - passed;
            }
        }
    }

    if entry.min_days > 0 && passed < entry.min_days {
        return ExpiryOutcome {
            code: PamCode::AuthtokErr,
            days_left,
        };
    }

    ExpiryOutcome {
        code: PamCode::Success,
        days_left,
    }
}

/// Días desde epoch «hoy», como `time(NULL) / 86400` del C.
///
/// Si el reloj estuviera antes de 1970 devuelve -1 (la evaluación lo
/// trata como «cambio en el futuro» y responde éxito sin aviso).
pub fn today_days_now() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(elapsed) => (elapsed.as_secs() as i64) / SECONDS_PER_DAY,
        Err(_) => -1,
    }
}

#[cfg(test)]
mod tests {
    use crate::pam::PamCode;

    use super::*;

    /// Entrada base: último cambio el día 20000, sin caducidad práctica.
    fn sample() -> ExpiryData {
        ExpiryData {
            last_change: 20_000,
            min_days: 0,
            max_days: 99_999,
            warn_days: 7,
            inactive_days: -1,
            expire_days: -1,
        }
    }

    fn check(entry: &ExpiryData, today: i64) -> (PamCode, i64) {
        let outcome = evaluate(entry, today);
        (outcome.code, outcome.days_left)
    }

    #[test]
    fn no_expiry_inside_window() {
        // Ejemplo de la especificación: hoy=20700, sin aviso todavía.
        assert_eq!(check(&sample(), 20_700), (PamCode::Success, -1));
    }

    #[test]
    fn expired_account_wins_over_everything() {
        let mut entry = sample();
        entry.expire_days = 20_700;
        entry.last_change = 0; // también pediría cambio: manda la cuenta
        assert_eq!(check(&entry, 20_700), (PamCode::AcctExpired, -1));
        assert_eq!(check(&entry, 20_699), (PamCode::NewAuthtokReqd, 0));
    }

    #[test]
    fn last_change_zero_requires_new_password() {
        let mut entry = sample();
        entry.last_change = 0;
        assert_eq!(check(&entry, 20_700), (PamCode::NewAuthtokReqd, 0));
    }

    #[test]
    fn aging_disabled_or_change_in_future_is_success() {
        let mut entry = sample();
        entry.last_change = -1;
        assert_eq!(check(&entry, 20_700), (PamCode::Success, -1));

        let mut entry = sample();
        entry.last_change = 20_800;
        assert_eq!(check(&entry, 20_700), (PamCode::Success, -1));
    }

    #[test]
    fn reaching_max_requires_new_password() {
        let mut entry = sample();
        entry.max_days = 100;
        assert_eq!(check(&entry, 20_100), (PamCode::NewAuthtokReqd, -1));
        assert_eq!(check(&entry, 20_099), (PamCode::Success, 1));
    }

    #[test]
    fn inactivity_limit_is_authtok_expired_with_negative_days() {
        let mut entry = sample();
        entry.max_days = 100;
        entry.inactive_days = 10;
        // Límite de inactividad: 110 días desde el último cambio.
        assert_eq!(check(&entry, 20_110), (PamCode::AuthtokExpired, 0));
        assert_eq!(check(&entry, 20_115), (PamCode::AuthtokExpired, -5));
        // Justo antes del límite ya pidió cambio por `sp_max` en 100..110.
        assert_eq!(check(&entry, 20_105), (PamCode::NewAuthtokReqd, -1));
    }

    #[test]
    fn warn_window_reports_days_left() {
        let mut entry = sample();
        entry.max_days = 100;
        entry.warn_days = 7;
        // Ventana de aviso: últimos 7 días antes de `max`.
        assert_eq!(check(&entry, 20_093), (PamCode::Success, 7));
        assert_eq!(check(&entry, 20_095), (PamCode::Success, 5));
        assert_eq!(check(&entry, 20_092), (PamCode::Success, -1));
    }

    #[test]
    fn warn_bigger_than_max_quirk() {
        // Fiel al C: warn_start = -1, así que siempre hay aviso.
        let mut entry = sample();
        entry.max_days = 100;
        entry.warn_days = 101;
        assert_eq!(check(&entry, 20_000), (PamCode::Success, 100));
    }

    #[test]
    fn too_recent_change_is_authtok_err() {
        let mut entry = sample();
        entry.min_days = 7;
        assert_eq!(check(&entry, 20_003), (PamCode::AuthtokErr, -1));
        assert_eq!(check(&entry, 20_007), (PamCode::Success, -1));
    }

    #[test]
    fn too_recent_keeps_warn_days_left_like_the_c_code() {
        // Passed=5 < min=10 y ya entró en ventana de aviso: el C conserva
        // los días de aviso al devolver PAM_AUTHTOK_ERR.
        let mut entry = sample();
        entry.max_days = 100;
        entry.warn_days = 99;
        entry.min_days = 10;
        assert_eq!(check(&entry, 20_005), (PamCode::AuthtokErr, 95));
    }

    #[test]
    fn max_disabled_still_checks_min() {
        let mut entry = sample();
        entry.max_days = -1;
        entry.min_days = 7;
        assert_eq!(check(&entry, 20_003), (PamCode::AuthtokErr, -1));
        assert_eq!(check(&entry, 20_700), (PamCode::Success, -1));
    }
}
