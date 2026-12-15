//! Errores de `coli-tty`.

use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Errores de terminal y sesión.
#[derive(Debug, Error)]
pub enum TtyError {
    /// No se pudo abrir la terminal.
    #[error("no se pudo abrir la terminal {path}: {source}")]
    Open {
        /// Ruta de la terminal.
        path: PathBuf,
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// No se pudo duplicar la terminal en stdin/stdout/stderr.
    #[error("no se pudo conectar la terminal {path} a stdin/stdout/stderr: {source}")]
    Dup {
        /// Ruta de la terminal.
        path: PathBuf,
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// No se pudo crear una sesión nueva.
    #[error("no se pudo crear una sesión nueva (setsid): {source}")]
    Session {
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// No se pudo tomar el control de la terminal.
    #[error("no se pudo tomar el control de la terminal (TIOCSCTTY): {source}")]
    ControllingTerminal {
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// No se pudieron cerrar los descriptores heredados.
    #[error("no se pudieron cerrar los descriptores heredados: {source}")]
    CloseInherited {
        /// Error del sistema.
        #[source]
        source: io::Error,
    },
}
