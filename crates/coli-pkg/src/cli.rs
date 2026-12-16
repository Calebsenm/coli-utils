//! Argumentos de línea de comandos (clap).
//!
//! `prefix` y `yes` son globales: pueden ir antes o después del
//! subcomando (`coli --yes install …` o `coli install --yes …`).

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Gestor de paquetes de ColiOS: instala binarios de releases de GitHub.
#[derive(Parser, Debug)]
#[command(name = "coli", version, about = "Gestor de paquetes de ColiOS")]
pub struct Cli {
    /// Prefijo de instalación (defecto: $COLI_PREFIX o /usr/local).
    #[arg(long, global = true)]
    pub prefix: Option<PathBuf>,

    /// Confirmar la instalación sin preguntar.
    #[arg(long, global = true)]
    pub yes: bool,

    /// Subcomando a ejecutar.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcomando del gestor.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Instalar un binario desde una release de GitHub.
    Install {
        /// `github:owner/repo[@version]`, la URL del repo o de una release (`.../releases/tag/<tag>`).
        spec: String,
    },
    /// Quitar un paquete instalado.
    Remove {
        /// Nombre del paquete instalado a quitar.
        name: String,
    },
    /// Listar paquetes instalados.
    List,
}
