//! Orquestación de subcomandos: resuelve la release pedida, pide
//! confirmación, descarga/verifica, extrae e instala.
//!
//! La única fuente de paquetes es una release de GitHub
//! (`github:owner/repo[@versión]`): el proyecto upstream mantiene su
//! release; `coli` solo la descarga verificada y la instala. No hay
//! catálogo que mantener ni código que compilar en local.

use std::io::{self, BufRead, IsTerminal, Write};

use crate::cli::Command;
use crate::config::Config;
use crate::download;
use crate::error::{PkgError, Result};
use crate::github;
use crate::install;

/// Ejecuta el subcomando ya parseado con su configuración.
pub fn run(config: &Config, command: &Command) -> Result<()> {
    match command {
        Command::Install { spec } => cmd_install(config, spec),
        Command::Remove { name } => cmd_remove(config, name),
        Command::List => cmd_list(config),
    }
}

/// Paquete ya resuelto desde GitHub, listo para confirmar e instalar.
struct InstallPlan {
    /// Nombre registrado: el repo, que es el binario buscado en el asset.
    name: String,
    /// Versión registrada (tag sin la `v` inicial si la trae).
    version: String,
    /// Origen legible para el registro (`github:owner/repo@tag`).
    source_label: String,
    /// Resumen para el prompt de confirmación.
    summary: String,
    /// URL directa del asset elegido.
    url: String,
    /// sha256 esperado, tomado del digest publicado por la API.
    expected_sha256: String,
}

fn cmd_install(config: &Config, spec: &str) -> Result<()> {
    let plan = resolve_plan(spec)?;
    confirm(config, &plan.summary)?;

    let bytes = download::get(&plan.url)?;
    let sha256 = download::verify_sha256(&plan.name, &bytes, &plan.expected_sha256)?;
    let (binary_name, binary_bytes) = download::extract_binary(&bytes, Some(&plan.name))?;
    let dest = install::install_binary(
        &config.prefix,
        &plan.name,
        &plan.version,
        &plan.source_label,
        &sha256,
        &binary_name,
        &binary_bytes,
    )?;
    println!("instalado {} {} -> {}", plan.name, plan.version, dest.display());
    Ok(())
}

/// Resuelve la especificación contra GitHub (sin descargar el asset).
fn resolve_plan(spec: &str) -> Result<InstallPlan> {
    let (owner, repo, version) = github::parse_github_spec(spec)?;
    let package = github::resolve_github_version(&owner, &repo, version.as_deref())?;
    // Sin digest publicado no hay verificación posible: se rechaza.
    // (La confirmación del usuario no sustituye al hash.)
    let Some(digest) = package.asset.digest.clone() else {
        return Err(PkgError::MissingDigest {
            url: package.asset.url.clone(),
        });
    };
    Ok(InstallPlan {
        name: package.repo.clone(),
        version: package.version.clone(),
        source_label: format!("github:{}/{}@{}", package.owner, package.repo, package.tag),
        summary: format!(
            "{} {} desde github:{}/{}\nasset: {}\nsha256: {}",
            package.repo, package.version, package.owner, package.repo, package.asset.name, digest
        ),
        url: package.asset.url.clone(),
        expected_sha256: digest,
    })
}

fn cmd_remove(config: &Config, name: &str) -> Result<()> {
    install::remove_package(&config.prefix, name)?;
    println!("quitado {name}");
    Ok(())
}

fn cmd_list(config: &Config) -> Result<()> {
    for record in install::list_installed(&config.prefix)? {
        let sha_prefix: String = record.sha256.chars().take(12).collect();
        println!(
            "{} {} ({}) sha256:{}",
            record.name, record.version, record.source, sha_prefix
        );
    }
    Ok(())
}

/// Pregunta por stdin salvo `--yes` o stdin no-interactivo (abortar).
fn confirm(config: &Config, summary: &str) -> Result<()> {
    if config.yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        return Err(PkgError::Aborted);
    }
    print!("{summary}\nInstalar? [s/N] ");
    let _ignored = io::stdout().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if is_affirmative(&line) {
        Ok(())
    } else {
        Err(PkgError::Aborted)
    }
}

/// ¿La respuesta escrita confirma? Acepta s/si/sí/y/yes sin mayúsculas.
fn is_affirmative(answer: &str) -> bool {
    matches!(
        answer.trim().to_lowercase().as_str(),
        "s" | "si" | "sí" | "y" | "yes"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn affirmative_answers() {
        for answer in ["s", "S", "si", "sí", "SÍ", "y", "yes", "  Sí  ", "\tyes\n"] {
            assert!(is_affirmative(answer), "{answer:?}");
        }
        for answer in ["", "n", "no", "sip", "yes!", " s s"] {
            assert!(!is_affirmative(answer), "{answer:?}");
        }
    }
}
