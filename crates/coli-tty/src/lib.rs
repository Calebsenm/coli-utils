//! Primitivas de terminal y sesión para las utilidades de consola de ColiOS.
//!
//! El crate no sabe de PAM ni de login: solo abre una TTY, la conecta a
//! stdin/stdout/stderr, crea una sesión y toma el control de la terminal.
//! Esa separación permite reutilizarlo en `coli-getty`, en un futuro
//! `coli-login` o en pruebas de consola.
//!
//! # Seguridad
//!
//! Todo el código `unsafe` vive en el módulo privado `sys`. Las funciones
//! públicas son seguras y documentan sus errores.

#![deny(unsafe_code)]
#![warn(missing_docs)]

mod error;
#[allow(unsafe_code)]
mod sys;

pub use error::TtyError;

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Terminal abierta, todavía sin conectar a stdin/stdout/stderr.
#[derive(Debug)]
pub struct Tty {
    file: File,
    path: PathBuf,
}

impl Tty {
    /// Abre `path` en lectura/escritura sin convertirla en terminal controladora.
    ///
    /// # Errors
    ///
    /// Devuelve [`TtyError::Open`] si el archivo no existe, no se puede abrir
    /// o no hay permisos.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TtyError> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)
            .map_err(|source| TtyError::Open {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// Ruta con la que se abrió la terminal.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Descriptor crudo de la terminal.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    /// Indica si el descriptor es realmente una terminal.
    #[must_use]
    pub fn is_tty(&self) -> bool {
        sys::isatty(self.file.as_raw_fd())
    }

    /// Duplica la terminal en stdin, stdout y stderr.
    ///
    /// Consume el handle. El descriptor original se conserva como 0, 1 o 2;
    /// los descriptores extra se cierran con [`close_inherited_fds`].
    ///
    /// # Errors
    ///
    /// Devuelve [`TtyError::Dup`] si `dup2(2)` falla.
    pub fn attach_stdio(self) -> Result<(), TtyError> {
        let Self { file, path } = self;
        sys::attach_stdio(file.as_raw_fd()).map_err(|source| TtyError::Dup { path, source })?;
        // El fd ya es 0/1/2; evitar que Drop cierre la terminal.
        std::mem::forget(file);
        Ok(())
    }
}

/// Garantiza que el proceso sea líder de su propia sesión.
///
/// Horust ya llama `setsid(2)` en el hijo antes de `exec`, así que un getty
/// lanzado por Horust suele ser líder de sesión y un segundo `setsid` falla
/// con `EPERM`. En ese caso se acepta el estado actual; si el proceso no es
/// líder, el error se propaga.
///
/// # Errors
///
/// Devuelve [`TtyError::Session`] si no se puede crear una sesión y el
/// proceso tampoco es líder de una.
pub fn ensure_session() -> Result<(), TtyError> {
    if let Err(source) = sys::setsid() {
        let already_leader = source.raw_os_error() == Some(libc::EPERM) && sys::is_session_leader();
        if !already_leader {
            return Err(TtyError::Session { source });
        }
    }
    Ok(())
}

/// Convierte `fd` en la terminal controladora de la sesión actual.
///
/// `steal` corresponde al argumento de `TIOCSCTTY`: `false` solo la toma si
/// está libre; `true` intenta arrebatarla a otra sesión.
///
/// # Errors
///
/// Devuelve [`TtyError::ControllingTerminal`] si el `ioctl` falla.
pub fn acquire_controlling_terminal(fd: RawFd, steal: bool) -> Result<(), TtyError> {
    sys::tiocsctty(fd, steal).map_err(|source| TtyError::ControllingTerminal { source })
}

/// Cierra todos los descriptores heredados mayores o iguales a 3.
///
/// Usa `close_range(2)` en Linux y cae a `/proc/self/fd` si el kernel no lo
/// soporta. Se llama después de conectar la TTY a stdin/stdout/stderr.
///
/// # Errors
///
/// Devuelve [`TtyError::CloseInherited`] si no se pueden cerrar.
pub fn close_inherited_fds() -> Result<(), TtyError> {
    sys::close_inherited(3).map_err(|source| TtyError::CloseInherited { source })
}
