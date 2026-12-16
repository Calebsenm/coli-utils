//! Configuración resuelta: prefijo de instalación y confirmación.
//!
//! Único sitio que lee la variable de entorno `COLI_PREFIX`, con
//! precedencia: `--prefix` > `$COLI_PREFIX` > `/usr/local`.
//! La resolución vive en una función pura (`resolve_prefix`) para
//! poder testear la precedencia sin tocar el entorno del proceso.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::cli::Cli;

/// Prefijo de instalación por defecto.
pub const DEFAULT_PREFIX: &str = "/usr/local";

/// Configuración validada de una corrida de `coli`.
#[derive(Debug)]
pub struct Config {
    /// Prefijo de instalación (`bin/` y `lib/coli/` cuelgan de aquí).
    pub prefix: PathBuf,
    /// Confirmar instalaciones sin preguntar (`--yes`).
    pub yes: bool,
}

impl Config {
    /// Construye la configuración desde la CLI y el entorno.
    pub fn from_cli(cli: &Cli) -> Self {
        Self {
            prefix: resolve_prefix(cli.prefix.clone(), std::env::var_os("COLI_PREFIX")),
            yes: cli.yes,
        }
    }
}

fn resolve_prefix(flag: Option<PathBuf>, env: Option<OsString>) -> PathBuf {
    if let Some(prefix) = flag {
        return prefix;
    }
    match env.filter(|value| !value.is_empty()) {
        Some(value) => PathBuf::from(value),
        None => PathBuf::from(DEFAULT_PREFIX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_precedence_flag_then_env_then_default() {
        let flag = Some(PathBuf::from("/opt/coli"));
        let env = Some(OsString::from("/env/prefix"));
        assert_eq!(resolve_prefix(flag, env.clone()), PathBuf::from("/opt/coli"));
        assert_eq!(resolve_prefix(None, env), PathBuf::from("/env/prefix"));
        assert_eq!(
            resolve_prefix(None, Some(OsString::new())),
            PathBuf::from(DEFAULT_PREFIX)
        );
        assert_eq!(resolve_prefix(None, None), PathBuf::from(DEFAULT_PREFIX));
    }
}
