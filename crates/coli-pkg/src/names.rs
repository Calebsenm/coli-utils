//! Validación de nombres de paquete y de binario.
//!
//! Un nombre válido es un solo segmento de ruta seguro: sin separadores,
//! sin `.`/`..`, sin empezar con `-` (para que no se confunda con una
//! opción de CLI) y solo con caracteres de nombre de archivo habituales.
//! Lo usan la instalación y el borrado de registros, para que ambas
//! superficies apliquen exactamente la misma regla.

use crate::error::{PkgError, Result};

/// Valida un nombre de paquete o de binario.
///
/// # Errors
///
/// [`PkgError::InvalidName`] si está vacío, es `.`/`..`, empieza con
/// `-` o contiene caracteres fuera de `[A-Za-z0-9._+-]`.
pub(crate) fn validate_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if valid {
        Ok(())
    } else {
        Err(PkgError::InvalidName(name.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_typical_names() {
        for name in ["kibi", "rg", "mytool-v1.2+beta", "a_b-c.d"] {
            assert!(validate_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn rejects_traversal_and_odd_names() {
        for name in ["", ".", "..", "../evil", "a/b", "a\\b", "-flag", "a b", "a:b", "a=b"] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
    }
}
