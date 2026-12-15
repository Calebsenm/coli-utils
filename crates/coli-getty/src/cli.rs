//! Argumentos de línea de comandos.

use std::path::PathBuf;

use clap::Parser;

use crate::config::Config;
use crate::error::GettyError;

/// Getty mínimo de ColiOS: prepara una TTY y ejecuta `login`.
#[derive(Debug, Parser)]
#[command(
    name = "coli-getty",
    version,
    about = "Prepara la consola de ColiOS y ejecuta login",
    long_about = None
)]
pub struct Cli {
    /// Terminal a usar; si se omite, se autodetecta.
    #[arg(short, long, env = "COLI_TTY", value_name = "RUTA")]
    pub tty: Option<PathBuf>,

    /// Binario login que se ejecutará al final.
    #[arg(
        long,
        env = "COLI_LOGIN",
        default_value = "/usr/bin/login",
        value_name = "RUTA"
    )]
    pub login: PathBuf,

    /// Texto del banner; tiene prioridad sobre el archivo.
    #[arg(long, value_name = "TEXTO")]
    pub banner: Option<String>,

    /// Archivo del banner.
    #[arg(long, env = "COLI_BANNER_FILE", value_name = "RUTA")]
    pub banner_file: Option<PathBuf>,

    /// No mostrar banner.
    #[arg(long)]
    pub no_banner: bool,

    /// Intentar arrebatar la TTY si ya tiene terminal controladora.
    #[arg(long)]
    pub steal_tty: bool,

    /// Validar configuración y TTY, imprimir el resultado y salir.
    #[arg(long)]
    pub check: bool,

    /// Valor de TERM para login; por defecto el entorno o `linux`.
    #[arg(long, env = "TERM", value_name = "TERM")]
    pub term: Option<String>,
}

impl Cli {
    /// Convierte los argumentos en configuración validada.
    ///
    /// # Errors
    ///
    /// Devuelve un error si la TTY, el binario login o el banner no son
    /// válidos.
    pub fn into_config(self) -> Result<Config, GettyError> {
        Config::from_cli(self)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn parses_explicit_paths() {
        let args = [
            "coli-getty",
            "--tty",
            "/dev/ttyS0",
            "--login",
            "/bin/sh",
            "--no-banner",
        ];
        let cli = Cli::try_parse_from(args).expect("parsear argumentos");
        assert_eq!(cli.tty.as_deref(), Some(Path::new("/dev/ttyS0")));
        assert_eq!(cli.login, std::path::PathBuf::from("/bin/sh"));
        assert!(cli.no_banner);
    }
}
