//! Errores de `coli-getty`.

use std::io;
use std::path::PathBuf;
use thiserror::Error;

/// Errores de configuración, terminal y ejecución.
#[derive(Debug, Error)]
pub enum GettyError {
    /// No hay ninguna TTY de las candidatas.
    #[error("no se encontró una terminal entre: {candidates}")]
    NoTty {
        /// Lista de rutas probadas.
        candidates: String,
    },

    /// La ruta de la TTY no existe.
    #[error("la terminal {path} no existe")]
    TtyMissing {
        /// Ruta de la terminal.
        path: PathBuf,
    },

    /// La ruta no es un dispositivo de caracteres.
    #[error("la terminal {path} no es un dispositivo de caracteres")]
    NotACharDevice {
        /// Ruta de la terminal.
        path: PathBuf,
    },

    /// El descriptor no es una TTY.
    #[error("{path} no es una terminal (isatty falló)")]
    NotATty {
        /// Ruta de la terminal.
        path: PathBuf,
    },

    /// No se pudo leer metadata de una ruta.
    #[error("no se pudo leer {path}: {source}")]
    Metadata {
        /// Ruta afectada.
        path: PathBuf,
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// El binario login no existe.
    #[error("el binario login {path} no existe")]
    LoginMissing {
        /// Ruta del binario.
        path: PathBuf,
    },

    /// El binario login no es ejecutable.
    #[error("el binario login {path} no es un archivo ejecutable")]
    LoginNotExecutable {
        /// Ruta del binario.
        path: PathBuf,
    },

    /// El banner explícito no existe.
    #[error("el archivo de banner {path} no existe")]
    BannerNotFound {
        /// Ruta del banner.
        path: PathBuf,
    },

    /// No se pudo leer el banner.
    #[error("no se pudo leer el banner {path}: {source}")]
    BannerRead {
        /// Ruta del banner.
        path: PathBuf,
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// No se pudo escribir el banner en la terminal.
    #[error("no se pudo escribir el banner: {source}")]
    WriteBanner {
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// Error de la capa de terminal.
    #[error(transparent)]
    Tty(#[from] coli_tty::TtyError),

    /// No se pudo ejecutar login.
    #[error("no se pudo ejecutar {path}: {source}")]
    Exec {
        /// Ruta del binario.
        path: PathBuf,
        /// Error del sistema.
        #[source]
        source: io::Error,
    },
}
