//! Errores de `coli` (gestor de paquetes de ColiOS).
//!
//! Todos los errores son tipados y llevan contexto (ruta, URL o nombre)
//! para que el mensaje que ve el usuario diga qué falló y dónde, sin
//! tener que adivinar desde un error del sistema pelado.

use std::io;

use thiserror::Error;

/// Errores del gestor de paquetes.
#[derive(Debug, Error)]
pub enum PkgError {
    /// Falló una descarga (red, HTTP o lectura).
    #[error("descarga fallida ({url}): {message}")]
    Download {
        /// URL que se estaba descargando.
        url: String,
        /// Causa del fallo.
        message: String,
    },

    /// El sha256 obtenido no coincide con el esperado.
    #[error("sha256 no coincide para {name}: esperado {expected}, obtenido {actual}")]
    ShaMismatch {
        /// Paquete afectado.
        name: String,
        /// Hash esperado (digest publicado por la release).
        expected: String,
        /// Hash calculado sobre lo descargado.
        actual: String,
    },

    /// La descarga de GitHub no trae digest y se rechaza por política.
    #[error("la release no publica digest sha256 para {url}: instalación rechazada")]
    MissingDigest {
        /// URL del asset sin digest verificable.
        url: String,
    },

    /// Respuesta de GitHub con formato inesperado.
    #[error("respuesta inválida de GitHub: {0}")]
    GithubInvalid(String),

    /// La release no tiene un asset linux x86_64 válido.
    #[error("sin asset linux x86_64 válido en la release {tag}")]
    NoAsset {
        /// Tag de la release consultada.
        tag: String,
    },

    /// La especificación `github:owner/repo` o URL no es válida.
    #[error("especificación de GitHub inválida: {0} (usa github:owner/repo[@versión])")]
    InvalidGithubSpec(String),

    /// El binario buscado no está dentro del tarball.
    #[error("el binario {0} no se encontró dentro del paquete")]
    BinaryNotFound(String),

    /// Se superó un tope de tamaño (descarga o entrada extraída).
    #[error("{item} supera el tope de {limit} bytes")]
    TooLarge {
        /// Qué cosa supera el tope (URL o archivo del tarball).
        item: String,
        /// Tope en bytes que se superó.
        limit: usize,
    },

    /// El paquete pedido no está instalado.
    #[error("paquete no instalado: {0} (prueba `coli list`)")]
    NotInstalled(String),

    /// No se pudo leer un registro de paquete instalado.
    #[error("no se pudo leer el registro {path}: {source}")]
    RecordRead {
        /// Ruta del archivo de registro.
        path: String,
        /// Error del sistema.
        #[source]
        source: io::Error,
    },

    /// Un registro de paquete instalado tiene formato inválido.
    #[error("registro inválido {path}: {message}")]
    RecordInvalid {
        /// Ruta del archivo de registro.
        path: String,
        /// Descripción del problema.
        message: String,
    },

    /// Un campo que va a un registro contiene caracteres prohibidos.
    #[error("campo de registro inválido: {0}")]
    InvalidRecordField(String),

    /// Nombre de paquete o binario inválido (vacío, separadores, etc.).
    #[error("nombre inválido: {0}")]
    InvalidName(String),

    /// El usuario no confirmó la instalación.
    #[error("instalación abortada por el usuario (usa --yes para confirmar)")]
    Aborted,

    /// Error de entrada/salida sin contexto adicional.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Resultado abreviado con el error del gestor.
pub type Result<T> = std::result::Result<T, PkgError>;
