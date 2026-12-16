//! Instalación en disco: binario en `<prefix>/bin` y registro clave=valor
//! en `<prefix>/lib/coli/installed/<nombre>.txt`.
//!
//! El registro es lo único que `remove`/`list` consultan: nunca se borra
//! nada que no esté registrado, y el binario registrado se valida con la
//! misma regla de nombres antes de tocar disco.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::download::SHA256_HEX_LEN;
use crate::error::{PkgError, Result};
use crate::names::validate_name;

/// Registro de un paquete instalado, tal como queda en disco.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Nombre del paquete (clave del registro).
    pub name: String,
    /// Versión registrada al instalar.
    pub version: String,
    /// De dónde vino (`github:owner/repo@tag`).
    pub source: String,
    /// sha256 hex del tarball del que salió el binario.
    pub sha256: String,
    /// Archivo en `<prefix>/bin` que se instaló.
    pub binary: String,
}

/// Directorio de ejecutables del prefijo.
pub fn bin_dir(prefix: &Path) -> PathBuf {
    prefix.join("bin")
}

/// Directorio de registros del prefijo.
pub fn db_dir(prefix: &Path) -> PathBuf {
    prefix.join("lib").join("coli").join("installed")
}

/// Un campo de registro no puede romper el formato clave=valor con
/// saltos de línea ni signos `=`.
fn check_record_field(value: &str) -> Result<()> {
    if value.contains(['\n', '\r', '=']) {
        Err(PkgError::InvalidRecordField(value.to_string()))
    } else {
        Ok(())
    }
}

fn check_sha256(sha256: &str) -> Result<()> {
    let valid = sha256.len() == SHA256_HEX_LEN
        && sha256.bytes().all(|byte| byte.is_ascii_hexdigit());
    if valid {
        Ok(())
    } else {
        Err(PkgError::InvalidRecordField(format!("sha256 inválido: {sha256}")))
    }
}

/// Escribe `bytes` en `path` vía temporal en el mismo directorio +
/// `rename` (atómico en el mismo filesystem). Si algo falla, el
/// temporal se borra y el destino anterior queda intacto.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| PkgError::InvalidName(path.display().to_string()))?;
    let tmp = path.with_file_name(format!(".{file_name}.tmp{}", std::process::id()));
    let write_tmp = || -> Result<()> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        Ok(())
    };
    if let Err(error) = write_tmp() {
        let _ignored = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ignored = std::fs::remove_file(&tmp);
        return Err(error.into());
    }
    Ok(())
}

/// Instala `bytes` como `<prefix>/bin/<binary_name>` y deja su registro.
///
/// Si ya había un registro con otro binario, el anterior se quita
/// después de escribir el nuevo (reinstalar no deja huérfanos).
///
/// # Errors
///
/// [`PkgError::InvalidName`] / [`PkgError::InvalidRecordField`] ante
/// nombres o campos inseguros, o el error de escritura que corresponda.
pub fn install_binary(
    prefix: &Path,
    name: &str,
    version: &str,
    source: &str,
    sha256: &str,
    binary_name: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    validate_name(name)?;
    validate_name(binary_name)?;
    check_record_field(version)?;
    check_record_field(source)?;
    check_sha256(sha256)?;

    let previous_binary = existing_binary_name(prefix, name);
    let bin_dir = bin_dir(prefix);
    let db_dir = db_dir(prefix);
    std::fs::create_dir_all(&bin_dir)?;
    std::fs::create_dir_all(&db_dir)?;

    let dest = bin_dir.join(binary_name);
    write_atomic(&dest, bytes, 0o755)?;
    let record = format!(
        "name={name}\nversion={version}\nsource={source}\nsha256={sha256}\nbinary={binary_name}\n"
    );
    write_atomic(&db_dir.join(format!("{name}.txt")), record.as_bytes(), 0o644)?;

    if let Some(old) = previous_binary.filter(|old| old != binary_name) {
        let old_path = bin_dir.join(old);
        if old_path.exists() {
            std::fs::remove_file(&old_path)?;
        }
    }
    Ok(dest)
}

/// Binario registrado hoy para `name`, si hay registro legible.
fn existing_binary_name(prefix: &Path, name: &str) -> Option<String> {
    let text = std::fs::read_to_string(db_dir(prefix).join(format!("{name}.txt"))).ok()?;
    parse_record(&text).map(|record| record.binary)
}

fn parse_record(text: &str) -> Option<Record> {
    let get = |key: &str| -> Option<String> {
        text.lines()
            .find_map(|line| line.split_once('=').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()))
    };
    Some(Record {
        name: get("name")?,
        version: get("version").unwrap_or_default(),
        source: get("source").unwrap_or_default(),
        sha256: get("sha256").unwrap_or_default(),
        binary: get("binary")?,
    })
}

/// Lista los paquetes instalados, ordenados por nombre.
///
/// # Errors
///
/// [`PkgError::RecordRead`] / [`PkgError::RecordInvalid`] si un registro
/// no se puede leer o no tiene el formato esperado: ningún paquete se
/// omite en silencio.
pub fn list_installed(prefix: &Path) -> Result<Vec<Record>> {
    let dir = db_dir(prefix);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        if !path.extension().is_some_and(|ext| ext == "txt") {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|source| PkgError::RecordRead {
            path: path.display().to_string(),
            source,
        })?;
        let record = parse_record(&text).ok_or_else(|| PkgError::RecordInvalid {
            path: path.display().to_string(),
            message: "registro sin name/binary".to_string(),
        })?;
        records.push(record);
    }
    records.sort_by_key(|record| record.name.clone());
    Ok(records)
}

/// Quita el binario y el registro de un paquete instalado.
///
/// Solo borra lo que el registro declara, validado de nuevo: un
/// registro manipulado con `binary=../algo` se rechaza sin tocar nada.
///
/// # Errors
///
/// [`PkgError::NotInstalled`] si no hay registro legible,
/// [`PkgError::RecordRead`] / [`PkgError::RecordInvalid`] si el registro
/// existe pero está roto, o [`PkgError::InvalidName`] si el binario
/// registrado no es un nombre seguro.
pub fn remove_package(prefix: &Path, name: &str) -> Result<()> {
    validate_name(name)?;
    let record_path = db_dir(prefix).join(format!("{name}.txt"));
    let text = match std::fs::read_to_string(&record_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(PkgError::NotInstalled(name.to_string()))
        }
        Err(source) => {
            return Err(PkgError::RecordRead {
                path: record_path.display().to_string(),
                source,
            })
        }
    };
    let record = parse_record(&text).ok_or_else(|| PkgError::RecordInvalid {
        path: record_path.display().to_string(),
        message: "registro sin name/binary".to_string(),
    })?;
    validate_name(&record.binary)?;
    let dest = bin_dir(prefix).join(&record.binary);
    if dest.exists() {
        std::fs::remove_file(&dest)?;
    }
    std::fs::remove_file(&record_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_prefix(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("coli-pkg-test-{tag}-{}", std::process::id()));
        let _ignored = std::fs::remove_dir_all(&dir);
        dir.join("prefix")
    }

    #[test]
    fn record_roundtrip_and_remove() {
        let prefix = test_prefix("roundtrip");
        install_binary(
            &prefix,
            "kibi",
            "0.3.3",
            "github:o/tool@v1",
            &"a".repeat(64),
            "kibi",
            b"fake-binary",
        )
        .expect("instalar");
        let listed = list_installed(&prefix).expect("listar");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].version, "0.3.3");
        assert_eq!(listed[0].sha256, "a".repeat(64));

        remove_package(&prefix, "kibi").expect("quitar");
        assert!(list_installed(&prefix).expect("listar").is_empty());
        assert!(!bin_dir(&prefix).join("kibi").exists());
        let _ignored = std::fs::remove_dir_all(prefix.parent().expect("prefix con padre"));
    }

    #[test]
    fn reinstall_with_other_binary_name_removes_the_old_one() {
        let prefix = test_prefix("reinstall");
        install_binary(&prefix, "tool", "1", "github:o/tool@v1", &"a".repeat(64), "tool-v1", b"v1").expect("instalar v1");
        install_binary(&prefix, "tool", "2", "github:o/tool@v1", &"b".repeat(64), "tool-v2", b"v2").expect("instalar v2");
        assert!(!bin_dir(&prefix).join("tool-v1").exists());
        assert_eq!(std::fs::read(bin_dir(&prefix).join("tool-v2")).expect("leer v2"), b"v2");
        let _ignored = std::fs::remove_dir_all(prefix.parent().expect("prefix con padre"));
    }

    #[test]
    fn corrupt_record_is_an_error_not_a_silent_skip() {
        let prefix = test_prefix("corrupt");
        let db = db_dir(&prefix);
        std::fs::create_dir_all(&db).expect("crear db");
        std::fs::write(db.join("roto.txt"), "sin-campos\n").expect("escribir registro roto");
        assert!(matches!(
            list_installed(&prefix),
            Err(PkgError::RecordInvalid { .. })
        ));
        let _ignored = std::fs::remove_dir_all(prefix.parent().expect("prefix con padre"));
    }

    #[test]
    fn remove_rejects_traversal_in_record_without_deleting_outside() {
        let prefix = test_prefix("traversal");
        install_binary(&prefix, "tool", "1", "github:o/tool@v1", &"a".repeat(64), "tool", b"fake").expect("instalar");
        let outside = prefix.join("evil");
        std::fs::write(&outside, b"no-borrar").expect("crear archivo fuera de bin");
        std::fs::write(
            db_dir(&prefix).join("tool.txt"),
            "name=tool\nversion=1\nsource=github:o/tool@v1\nbinary=../evil\n",
        )
        .expect("manipular registro");
        assert!(remove_package(&prefix, "tool").is_err());
        assert!(outside.exists());
        let _ignored = std::fs::remove_dir_all(prefix.parent().expect("prefix con padre"));
    }

    #[test]
    fn rejects_unsafe_names_and_record_fields() {
        let prefix = test_prefix("names");
        let sha = "a".repeat(64);
        assert!(install_binary(&prefix, "../evil", "1", "github:o/tool@v1", &sha, "x", b"x").is_err());
        assert!(install_binary(&prefix, "tool", "1\nname=evil", "github:o/tool@v1", &sha, "x", b"x").is_err());
        assert!(install_binary(&prefix, "tool", "1", "github:o/tool@v1", "corto", "x", b"x").is_err());
    }
}
