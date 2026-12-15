//! Resolución y validación de la configuración del getty.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::banner::BannerSource;
use crate::cli::Cli;
use crate::error::GettyError;

/// TTYs que se prueban cuando no se especifica una.
pub const DEFAULT_TTY_CANDIDATES: &[&str] = &["/dev/ttyS0", "/dev/tty1", "/dev/console"];

/// Valor de `TERM` cuando el entorno no trae uno.
pub const DEFAULT_TERM: &str = "linux";

/// Configuración validada de una ejecución de `coli-getty`.
#[derive(Debug, Clone)]
pub struct Config {
    /// Terminal que se abrirá.
    pub tty: PathBuf,
    /// Binario `login` que se ejecutará.
    pub login: PathBuf,
    /// Banner a mostrar.
    pub banner: BannerSource,
    /// Valor de `TERM` que se pasará a `login`.
    pub term: String,
    /// Si se intenta arrebatar la TTY.
    pub steal_tty: bool,
    /// Si solo se valida la configuración.
    pub check: bool,
}

impl Config {
    /// Construye la configuración desde los argumentos.
    ///
    /// # Errors
    ///
    /// Devuelve un error si `login` no es ejecutable, si no hay TTY válida o
    /// si el banner explícito no existe.
    pub fn from_cli(cli: Cli) -> Result<Self, GettyError> {
        validate_login(&cli.login)?;
        let tty = match cli.tty {
            Some(path) => validate_tty(&path)?,
            None => detect_tty()?,
        };
        let banner = BannerSource::resolve(cli.banner, cli.banner_file, cli.no_banner)?;
        let term = cli
            .term
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_TERM.to_string());
        Ok(Self {
            tty,
            login: cli.login,
            banner,
            term,
            steal_tty: cli.steal_tty,
            check: cli.check,
        })
    }
}

impl fmt::Display for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "tty: {}", self.tty.display())?;
        writeln!(formatter, "login: {}", self.login.display())?;
        writeln!(formatter, "banner: {}", self.banner)?;
        writeln!(formatter, "term: {}", self.term)?;
        write!(formatter, "steal_tty: {}", self.steal_tty)
    }
}

/// Detecta la primera TTY de [`DEFAULT_TTY_CANDIDATES`] que sea un dispositivo
/// de caracteres.
///
/// # Errors
///
/// Devuelve [`GettyError::NoTty`] si no existe ninguna.
pub fn detect_tty() -> Result<PathBuf, GettyError> {
    detect_tty_from(
        DEFAULT_TTY_CANDIDATES
            .iter()
            .map(|candidate| Path::new(*candidate)),
        is_char_device,
    )
}

fn detect_tty_from<'a, I, F>(candidates: I, is_valid: F) -> Result<PathBuf, GettyError>
where
    I: IntoIterator<Item = &'a Path>,
    F: Fn(&Path) -> bool,
{
    let mut tried = Vec::new();
    for candidate in candidates {
        tried.push(candidate.display().to_string());
        if is_valid(candidate) {
            return Ok(candidate.to_path_buf());
        }
    }
    Err(GettyError::NoTty {
        candidates: tried.join(", "),
    })
}

fn is_char_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;

    std::fs::metadata(path)
        .map(|metadata| metadata.file_type().is_char_device())
        .unwrap_or(false)
}

fn validate_tty(path: &Path) -> Result<PathBuf, GettyError> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = std::fs::metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            GettyError::TtyMissing {
                path: path.to_path_buf(),
            }
        } else {
            GettyError::Metadata {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    if !metadata.file_type().is_char_device() {
        return Err(GettyError::NotACharDevice {
            path: path.to_path_buf(),
        });
    }
    Ok(path.to_path_buf())
}

fn validate_login(path: &Path) -> Result<(), GettyError> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            GettyError::LoginMissing {
                path: path.to_path_buf(),
            }
        } else {
            GettyError::Metadata {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    let executable = metadata.is_file() && (metadata.permissions().mode() & 0o111) != 0;
    if !executable {
        return Err(GettyError::LoginNotExecutable {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_the_first_valid_candidate() {
        let candidates = [Path::new("/dev/ttyS0"), Path::new("/dev/tty1")];
        let found = detect_tty_from(candidates, |path| path == Path::new("/dev/tty1"))
            .expect("encontrar tty");
        assert_eq!(found, PathBuf::from("/dev/tty1"));
    }

    #[test]
    fn reports_no_tty() {
        let candidates = [Path::new("/dev/ttyS0")];
        let error = detect_tty_from(candidates, |_| false).expect_err("no hay tty");
        assert!(matches!(error, GettyError::NoTty { .. }));
    }
}
