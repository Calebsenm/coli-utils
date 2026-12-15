//! Orquestación del getty.

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::Command;

use coli_tty::{acquire_controlling_terminal, close_inherited_fds, ensure_session, Tty};

use crate::config::Config;
use crate::error::GettyError;

/// Valida la configuración sin cambiar la sesión ni ejecutar login.
///
/// # Errors
///
/// Devuelve un error si la TTY no se puede abrir, no es una terminal o el
/// banner no se puede leer.
pub fn check(config: &Config) -> Result<(), GettyError> {
    let tty = Tty::open(&config.tty)?;
    if !tty.is_tty() {
        return Err(GettyError::NotATty {
            path: config.tty.clone(),
        });
    }
    let _ = config.banner.render()?;
    Ok(())
}

/// Prepara la consola y reemplaza el proceso por `login`.
///
/// Si `exec` tiene éxito, esta función no regresa. Si falla, devuelve el
/// error para que Horust pueda registrar y reintentar.
///
/// # Errors
///
/// Devuelve un error si falla la apertura de la TTY, `setsid`, `TIOCSCTTY`,
/// el cierre de descriptores, la escritura del banner o el `exec` de login.
pub fn run(config: &Config) -> Result<(), GettyError> {
    let banner = config.banner.render()?;
    let tty = Tty::open(&config.tty)?;
    if !tty.is_tty() {
        return Err(GettyError::NotATty {
            path: config.tty.clone(),
        });
    }

    tty.attach_stdio()?;
    ensure_session()?;
    acquire_controlling_terminal(libc::STDIN_FILENO, config.steal_tty)?;
    close_inherited_fds()?;

    if let Some(banner) = banner {
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(banner.as_bytes())
            .map_err(|source| GettyError::WriteBanner { source })?;
        stdout
            .flush()
            .map_err(|source| GettyError::WriteBanner { source })?;
    }

    let mut command = Command::new(&config.login);
    command.env("TERM", config.term.as_str());
    let source = command.exec();
    Err(GettyError::Exec {
        path: config.login.clone(),
        source,
    })
}
