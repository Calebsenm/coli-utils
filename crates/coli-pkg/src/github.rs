//! Resolución de paquetes desde GitHub, al estilo `go install pkg@version`:
//! se declara `github:owner/repo[@versión]` y se descarga la release
//! precompilada por el propio proyecto (asset linux x86_64, musl > gnu).
//! Nunca se compila nada en local. El sha256 sale del campo `digest`
//! que publica la API por asset; sin digest no se instala
//! (`PkgError::MissingDigest` en `app`).

use serde_json::Value;

use crate::download;
use crate::error::{PkgError, Result};

/// Un asset descargable de una release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetInfo {
    /// Nombre del archivo del asset (ej. `kibi-v0.3.3-x86_64-unknown-linux-musl.tar.gz`).
    pub name: String,
    /// URL de descarga directa del asset.
    pub url: String,
    /// sha256 del asset en hex minúsculas, si la API lo publica.
    pub digest: Option<String>,
}

/// Un paquete resuelto desde GitHub, listo para descargar e instalar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubPackage {
    /// Dueño del repo consultado.
    pub owner: String,
    /// Nombre del repo consultado.
    pub repo: String,
    /// Tag crudo de la release resuelta (ej. `v0.3.3`).
    pub tag: String,
    /// Versión registrada: el tag sin la `v` inicial si la trae.
    pub version: String,
    /// Asset elegido (el mejor linux x86_64 disponible).
    pub asset: AssetInfo,
}

/// Parsea `github:owner/repo[@versión]` o una URL de GitHub.
///
/// Formas aceptadas:
/// - `github:owner/repo` → última release (`version = None`)
/// - `github:owner/repo@v1.2.3` / `@1.2.3` → esa versión
/// - `github:owner/repo@latest` → última release
/// - `https://github.com/owner/repo` → última release
/// - `https://github.com/owner/repo/releases/tag/<tag>` → esa versión
///
/// Tolerancia deliberada: se acepta `http://`, segmentos vacíos
/// repetidos (`github://owner/repo`) y rutas extra en la URL más allá
/// de `releases/tag/<tag>` (se ignoran).
///
/// # Errors
///
/// [`PkgError::InvalidGithubSpec`] si falta el prefijo, no hay owner/repo
/// válidos o la versión tiene caracteres no permitidos.
pub fn parse_github_spec(spec: &str) -> Result<(String, String, Option<String>)> {
    let invalid = || PkgError::InvalidGithubSpec(spec.to_string());
    let (rest, is_url) = if let Some(rest) = spec.strip_prefix("github:") {
        (rest, false)
    } else if let Some(rest) = spec.strip_prefix("https://github.com/") {
        (rest, true)
    } else if let Some(rest) = spec.strip_prefix("http://github.com/") {
        (rest, true)
    } else {
        return Err(invalid());
    };
    let parts: Vec<&str> = rest.split('/').filter(|part| !part.is_empty()).collect();
    let enough = if is_url { parts.len() >= 2 } else { parts.len() == 2 };
    if !enough {
        return Err(invalid());
    }
    let (repo, mut version) = match parts[1].split_once('@') {
        Some((repo, requested)) => (repo, Some(requested.to_string())),
        None => (parts[1], None),
    };
    if is_url && parts.len() >= 5 && parts[2] == "releases" && parts[3] == "tag" {
        version = Some(parts[4].to_string());
    }
    if !valid_segment(parts[0]) || !valid_segment(repo) {
        return Err(invalid());
    }
    let version = match version {
        Some(requested) if requested.eq_ignore_ascii_case("latest") => None,
        Some(requested) if valid_version(&requested) => Some(requested),
        Some(_) => return Err(invalid()),
        None => None,
    };
    Ok((parts[0].to_string(), repo.to_string(), version))
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version != "."
        && version != ".."
        && version.len() <= 128
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Tags candidatos para una versión pedida, en orden de intento:
/// tal cual se escribió, y con `v` agregada si empieza con dígito
/// (`0.3.3` prueba `0.3.3` y luego `v0.3.3`).
fn candidate_tags(version: &str) -> Vec<String> {
    let mut tags = vec![version.to_string()];
    if version.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        tags.push(format!("v{version}"));
    }
    tags
}

/// Elige el mejor asset linux x86_64 de una lista (musl > gnu > genérico).
///
/// # Errors
///
/// [`PkgError::NoAsset`] si ninguno califica para `tag`.
pub fn choose_asset<'a>(assets: &'a [AssetInfo], tag: &str) -> Result<&'a AssetInfo> {
    fn rank(name: &str) -> Option<u8> {
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".tar.gz") || lower.ends_with(".tgz")) {
            return None;
        }
        if !lower.contains("x86_64") || !lower.contains("linux") {
            return None;
        }
        if lower.contains("musl") {
            Some(0)
        } else if lower.contains("gnu") {
            Some(1)
        } else {
            Some(2)
        }
    }
    assets
        .iter()
        .filter_map(|asset| rank(&asset.name).map(|rank| (rank, asset)))
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, asset)| asset)
        .ok_or_else(|| PkgError::NoAsset {
            tag: tag.to_string(),
        })
}

/// Quita la `v` inicial del tag solo si lo que sigue es un dígito
/// (`v1.2` → `1.2`, pero `vault-1` queda `vault-1`).
fn strip_version_prefix(tag: &str) -> String {
    let mut chars = tag.chars();
    match (chars.next(), chars.next()) {
        (Some('v'), Some(digit)) if digit.is_ascii_digit() => tag[1..].to_string(),
        _ => tag.to_string(),
    }
}

/// Resuelve una release de `owner/repo`: la última si `version` es
/// `None`, o el tag pedido (con fallback `v`+versión si empieza con
/// dígito y el tag exacto no existe).
///
/// # Errors
///
/// [`PkgError::Download`] si la API no responde (404 incluido, tras
/// agotar los tags candidatos), [`PkgError::GithubInvalid`] si el JSON
/// no tiene la forma esperada, o [`PkgError::NoAsset`] si la release
/// no trae un asset linux x86_64 válido.
pub fn resolve_github_version(
    owner: &str,
    repo: &str,
    version: Option<&str>,
) -> Result<GithubPackage> {
    let bytes = match version {
        None => fetch_release_bytes(owner, repo, None)?,
        Some(requested) => {
            let mut last_error: Option<PkgError> = None;
            let mut found: Option<Vec<u8>> = None;
            for tag in candidate_tags(requested) {
                match fetch_release_bytes(owner, repo, Some(&tag)) {
                    Ok(bytes) => {
                        found = Some(bytes);
                        break;
                    }
                    Err(error) => {
                        let is_not_found = matches!(
                            &error,
                            PkgError::Download { message, .. } if message == "HTTP 404"
                        );
                        if !is_not_found {
                            return Err(error);
                        }
                        last_error = Some(error);
                    }
                }
            }
            match found {
                Some(bytes) => bytes,
                None => match last_error {
                    Some(error) => return Err(error),
                    None => {
                        return Err(PkgError::GithubInvalid(format!(
                            "sin tags candidatos para {requested}"
                        )))
                    }
                },
            }
        }
    };
    parse_release(owner, repo, &bytes)
}

fn fetch_release_bytes(owner: &str, repo: &str, tag: Option<&str>) -> Result<Vec<u8>> {
    let url = match tag {
        Some(tag) => {
            format!("https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}")
        }
        None => format!("https://api.github.com/repos/{owner}/{repo}/releases/latest"),
    };
    download::get_with_headers(&url, &[("Accept", "application/vnd.github+json")])
}

/// Parsea el JSON de una release (sin red; testeable en aislamiento).
///
/// # Errors
///
/// [`PkgError::GithubInvalid`] si falta `tag_name` o `assets`, o
/// [`PkgError::NoAsset`] si ningún asset califica.
pub fn parse_release(owner: &str, repo: &str, bytes: &[u8]) -> Result<GithubPackage> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| PkgError::GithubInvalid(format!("JSON inválido: {error}")))?;
    let tag = value
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| PkgError::GithubInvalid("sin tag_name".into()))?
        .to_string();
    let raw_assets = value
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| PkgError::GithubInvalid("sin assets".into()))?;
    let mut assets = Vec::new();
    for raw in raw_assets {
        let (Some(name), Some(url)) = (
            raw.get("name").and_then(Value::as_str),
            raw.get("browser_download_url").and_then(Value::as_str),
        ) else {
            continue;
        };
        let digest = raw
            .get("digest")
            .and_then(Value::as_str)
            .and_then(|digest| digest.strip_prefix("sha256:"))
            .map(str::to_ascii_lowercase);
        assets.push(AssetInfo {
            name: name.to_string(),
            url: url.to_string(),
            digest,
        });
    }
    let asset = choose_asset(&assets, &tag)?.clone();
    Ok(GithubPackage {
        owner: owner.to_string(),
        repo: repo.to_string(),
        tag: tag.clone(),
        version: strip_version_prefix(&tag),
        asset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(name: &str) -> AssetInfo {
        AssetInfo {
            name: name.to_string(),
            url: format!("https://example.test/{name}"),
            digest: None,
        }
    }

    fn release_json(tag: &str) -> Vec<u8> {
        format!(
            r#"{{"tag_name":"{tag}","assets":[{{"name":"tool-{tag}-x86_64-unknown-linux-musl.tar.gz","browser_download_url":"https://example.test/tool.tar.gz","digest":"sha256:{digest}"}}]}}"#,
            digest = "A".repeat(64)
        )
        .into_bytes()
    }

    #[test]
    fn parses_short_and_url_specs() {
        assert_eq!(
            parse_github_spec("github:ilai-deutel/kibi").unwrap(),
            ("ilai-deutel".into(), "kibi".into(), None)
        );
        assert_eq!(
            parse_github_spec("github:ilai-deutel/kibi@v0.3.3").unwrap(),
            ("ilai-deutel".into(), "kibi".into(), Some("v0.3.3".into()))
        );
        assert_eq!(
            parse_github_spec("github:ilai-deutel/kibi@0.3.3").unwrap(),
            ("ilai-deutel".into(), "kibi".into(), Some("0.3.3".into()))
        );
        assert_eq!(
            parse_github_spec("github:ilai-deutel/kibi@latest").unwrap(),
            ("ilai-deutel".into(), "kibi".into(), None)
        );
        assert_eq!(
            parse_github_spec("https://github.com/ilai-deutel/kibi/releases/tag/v0.3.3").unwrap(),
            ("ilai-deutel".into(), "kibi".into(), Some("v0.3.3".into()))
        );
        assert_eq!(
            parse_github_spec("https://github.com/ilai-deutel/kibi").unwrap(),
            ("ilai-deutel".into(), "kibi".into(), None)
        );
        assert!(parse_github_spec("kibi").is_err());
        assert!(parse_github_spec("ilai-deutel/kibi").is_err());
        assert!(parse_github_spec("github:/kibi").is_err());
        assert!(parse_github_spec("github:../evil").is_err());
        assert!(parse_github_spec("github:owner/re po").is_err());
        assert!(parse_github_spec("github:owner/repo@").is_err());
        assert!(parse_github_spec("github:owner/repo@con espacios").is_err());
    }

    #[test]
    fn candidate_tags_try_exact_then_v_prefixed() {
        assert_eq!(candidate_tags("0.3.3"), vec!["0.3.3".to_string(), "v0.3.3".to_string()]);
        assert_eq!(candidate_tags("v0.3.3"), vec!["v0.3.3".to_string()]);
        assert_eq!(candidate_tags("vault-1"), vec!["vault-1".to_string()]);
    }

    #[test]
    fn prefers_musl_asset() {
        let assets = vec![
            asset("kibi-v0.3.3-x86_64-unknown-linux-gnu.tar.gz"),
            asset("kibi-v0.3.3-x86_64-pc-windows-msvc.zip"),
            asset("kibi-v0.3.3-x86_64-unknown-linux-musl.tar.gz"),
            asset("kibi-v0.3.3-x86_64-unknown-linux-musl.tar.gz.asc"),
        ];
        let chosen = choose_asset(&assets, "v0.3.3").expect("hay asset");
        assert!(chosen.name.contains("musl"));
    }

    #[test]
    fn no_linux_asset_is_an_error() {
        let assets = vec![asset("kibi-v0.3.3-x86_64-pc-windows-msvc.zip")];
        assert!(choose_asset(&assets, "v0.3.3").is_err());
    }

    #[test]
    fn parse_release_strips_v_only_before_digits() {
        let package = parse_release("o", "tool", &release_json("v1.2.3")).expect("release válida");
        assert_eq!(package.tag, "v1.2.3");
        assert_eq!(package.version, "1.2.3");
        assert_eq!(package.asset.digest.as_deref(), Some("a".repeat(64).as_str()));

        let package = parse_release("o", "tool", &release_json("vault-1")).expect("release válida");
        assert_eq!(package.tag, "vault-1");
        assert_eq!(package.version, "vault-1");
    }

    #[test]
    fn parse_release_rejects_missing_fields() {
        assert!(parse_release("o", "tool", b"{}").is_err());
        assert!(parse_release("o", "tool", b"not json").is_err());
    }
}
