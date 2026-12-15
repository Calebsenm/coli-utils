//! Selección y carga del banner de consola.

use std::fmt;
use std::fs;
use std::path::PathBuf;

use crate::error::GettyError;

/// Ruta por defecto del banner del sistema.
pub const DEFAULT_BANNER_PATH: &str = "/etc/coli/banner";

/// Banner usado cuando no hay archivo de sistema.
const BUILTIN_BANNER: &str = "\
ColiOS
Consola de sistema
------------------
";

/// Origen del banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BannerSource {
    /// Sin banner.
    None,
    /// Texto embebido en los argumentos.
    Inline(String),
    /// Archivo leído en cada render.
    File(PathBuf),
    /// Banner incorporado en el binario.
    Builtin,
}

impl BannerSource {
    /// Resuelve el origen según prioridad: `no_banner`, inline, archivo
    /// explícito, archivo por defecto o banner incorporado.
    ///
    /// # Errors
    ///
    /// Devuelve [`GettyError::BannerNotFound`] si se pidió un archivo
    /// explícito que no existe.
    pub fn resolve(
        inline: Option<String>,
        file: Option<PathBuf>,
        no_banner: bool,
    ) -> Result<Self, GettyError> {
        if no_banner {
            return Ok(Self::None);
        }
        if let Some(text) = inline {
            return Ok(Self::Inline(text));
        }
        if let Some(path) = file {
            if !path.is_file() {
                return Err(GettyError::BannerNotFound { path });
            }
            return Ok(Self::File(path));
        }
        let default = PathBuf::from(DEFAULT_BANNER_PATH);
        if default.is_file() {
            Ok(Self::File(default))
        } else {
            Ok(Self::Builtin)
        }
    }

    /// Devuelve el texto a mostrar, o `None` si no hay banner.
    ///
    /// # Errors
    ///
    /// Devuelve [`GettyError::BannerRead`] si el archivo no se puede leer.
    pub fn render(&self) -> Result<Option<String>, GettyError> {
        match self {
            Self::None => Ok(None),
            Self::Inline(text) => Ok(Some(text.clone())),
            Self::File(path) => {
                fs::read_to_string(path)
                    .map(Some)
                    .map_err(|source| GettyError::BannerRead {
                        path: path.clone(),
                        source,
                    })
            }
            Self::Builtin => Ok(Some(BUILTIN_BANNER.to_string())),
        }
    }
}

impl fmt::Display for BannerSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("none"),
            Self::Inline(_) => formatter.write_str("inline"),
            Self::File(path) => write!(formatter, "file {}", path.display()),
            Self::Builtin => formatter.write_str("builtin"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_banner_has_priority() {
        let source =
            BannerSource::resolve(Some("hola".to_string()), None, true).expect("resolver banner");
        assert_eq!(source, BannerSource::None);
    }

    #[test]
    fn inline_has_priority_over_file() {
        let source = BannerSource::resolve(
            Some("hola".to_string()),
            Some(PathBuf::from("/no/existe")),
            false,
        )
        .expect("resolver banner");
        assert_eq!(source, BannerSource::Inline("hola".to_string()));
    }

    #[test]
    fn explicit_missing_file_is_an_error() {
        let error = BannerSource::resolve(None, Some(PathBuf::from("/no/existe")), false)
            .expect_err("el archivo no existe");
        assert!(matches!(error, GettyError::BannerNotFound { .. }));
    }

    #[test]
    fn builtin_banner_is_not_empty() {
        let text = BannerSource::Builtin
            .render()
            .expect("renderizar banner")
            .expect("banner presente");
        assert!(text.contains("ColiOS"));
    }
}
