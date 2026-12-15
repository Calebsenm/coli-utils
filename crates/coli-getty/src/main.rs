//! `coli-getty`: prepara la consola y entrega el control a `login`.
//!
//! Flujo: abrir TTY -> conectar stdin/stdout/stderr -> `setsid` ->
//! `TIOCSCTTY` -> cerrar fds heredados -> banner -> `exec login`.
//! No autentica: eso es responsabilidad de `login` y PAM.

mod app;
mod banner;
mod cli;
mod config;
mod error;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
use crate::error::GettyError;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("coli-getty: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), GettyError> {
    let cli = Cli::parse();
    let config = cli.into_config()?;
    if config.check {
        app::check(&config)?;
        println!("{config}");
        return Ok(());
    }
    app::run(&config)
}
