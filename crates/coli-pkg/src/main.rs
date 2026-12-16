//! `coli` — gestor de paquetes de ColiOS (MVP).
//!
//! Única vía de instalación: una release de GitHub.
//!
//! ```bash
//! coli install github:ilai-deutel/kibi@v0.3.3   # versión exacta
//! coli install github:ilai-deutel/kibi          # última release
//! coli remove kibi
//! coli list
//! ```
//!
//! El proyecto upstream compila y publica su binario; `coli` lo
//! descarga (asset linux x86_64, musl > gnu), verifica el sha256 del
//! digest que publica la API, extrae el ejecutable y lo registra en
//! `<prefix>/bin` + `<prefix>/lib/coli/installed/`. Nunca compila
//! nada en local ni mantiene un catálogo propio.

mod app;
mod cli;
mod config;
mod download;
mod error;
mod github;
mod install;
mod names;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
use crate::config::Config;
use crate::error::Result;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("coli: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::from_cli(&cli);
    app::run(&config, &cli.command)
}
