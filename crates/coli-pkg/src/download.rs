//! Descarga HTTPS, verificación sha256 y extracción del binario.
//!
//! La red la resuelve `ureq` con rustls (sin OpenSSL del sistema), para
//! que el binario pueda ser estático musl en la imagen de ColiOS.
//!
//! Los topes de tamaño se aplican **mientras se lee** (`take`), no
//! después: ni una descarga ni una entrada descomprimida pueden
//! crecer sin límite en memoria.

use std::io::Read;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::error::{PkgError, Result};

/// Tope de descarga y de entrada extraída, en bytes.
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Longitud de un sha256 en hex (64 caracteres).
pub(crate) const SHA256_HEX_LEN: usize = 64;

const DOWNLOAD_TIMEOUT_SECS: u64 = 120;

/// Descarga `url` completa, acotada a [`MAX_BYTES`].
///
/// # Errors
///
/// [`PkgError::Download`] ante fallos de red/HTTP/lectura, o
/// [`PkgError::TooLarge`] si la respuesta supera el tope.
pub fn get(url: &str) -> Result<Vec<u8>> {
    get_with_headers(url, &[])
}

/// Como [`get`], con cabeceras extra (p. ej. `Accept` para la API de GitHub).
///
/// # Errors
///
/// [`PkgError::Download`] o [`PkgError::TooLarge`], como en [`get`].
pub fn get_with_headers(url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>> {
    let mut request = ureq::get(url)
        .set("User-Agent", "coli-pkg")
        .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS));
    for (key, value) in headers {
        request = request.set(key, value);
    }
    let response = request.call().map_err(|error| match error {
        ureq::Error::Status(code, _) => PkgError::Download {
            url: url.to_string(),
            message: format!("HTTP {code}"),
        },
        other => PkgError::Download {
            url: url.to_string(),
            message: other.to_string(),
        },
    })?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .by_ref()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| PkgError::Download {
            url: url.to_string(),
            message: error.to_string(),
        })?;
    if bytes.len() > MAX_BYTES {
        return Err(PkgError::TooLarge {
            item: url.to_string(),
            limit: MAX_BYTES,
        });
    }
    Ok(bytes)
}

/// sha256 de `bytes` en hex minúsculas.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(SHA256_HEX_LEN);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Verifica el sha256 de `bytes` contra `expected`.
///
/// Devuelve el hash real en minúsculas, para registrarlo sin recalcular.
///
/// # Errors
///
/// [`PkgError::ShaMismatch`] si no coinciden (comparación sin
/// distinguir mayúsculas en lo esperado).
pub fn verify_sha256(name: &str, bytes: &[u8], expected: &str) -> Result<String> {
    let actual = sha256_hex(bytes);
    if actual.eq_ignore_ascii_case(expected) {
        Ok(actual)
    } else {
        Err(PkgError::ShaMismatch {
            name: name.to_string(),
            expected: expected.to_ascii_lowercase(),
            actual,
        })
    }
}

/// Extrae un ejecutable de un tarball `.tar.gz` en memoria.
///
/// Busca primero el nombre pedido; si no se pide ninguno, acepta el
/// único archivo regular ejecutable (o el único archivo, si ninguno lo
/// es). No colecciona el tarball: una primera pasada junta solo
/// nombres y modos, y la segunda lee únicamente el archivo elegido.
///
/// # Errors
///
/// [`PkgError::BinaryNotFound`] si no hay un único candidato claro,
/// [`PkgError::TooLarge`] si la entrada supera el tope, o el error de
/// lectura/gzip del tarball.
pub fn extract_binary(tgz: &[u8], wanted: Option<&str>) -> Result<(String, Vec<u8>)> {
    let files = tar_file_names(tgz)?;
    let chosen = choose_file_name(&files, wanted)?;
    let bytes = read_named_entry(tgz, &chosen)?;
    Ok((chosen, bytes))
}

/// Primera pasada: `(nombre de archivo, es ejecutable)` de cada archivo regular.
fn tar_file_names(tgz: &[u8]) -> Result<Vec<(String, bool)>> {
    let mut archive = open_archive(tgz);
    let mut files = Vec::new();
    for entry in archive.entries()? {
        let entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        if let Some(file_name) = entry.path()?.file_name() {
            let executable = entry.header().mode()? & 0o111 != 0;
            files.push((file_name.to_string_lossy().into_owned(), executable));
        }
    }
    Ok(files)
}

/// Elige el archivo a extraer entre los nombres ya relevados.
fn choose_file_name(files: &[(String, bool)], wanted: Option<&str>) -> Result<String> {
    if let Some(want) = wanted {
        return if files.iter().any(|(name, _)| name == want) {
            Ok(want.to_string())
        } else {
            Err(PkgError::BinaryNotFound(want.to_string()))
        };
    }
    let executable: Vec<&str> = files
        .iter()
        .filter(|(_, is_executable)| *is_executable)
        .map(|(name, _)| name.as_str())
        .collect();
    let pool: Vec<&str> = if executable.is_empty() {
        files.iter().map(|(name, _)| name.as_str()).collect()
    } else {
        executable
    };
    if let [only] = pool.as_slice() {
        Ok((*only).to_string())
    } else {
        Err(PkgError::BinaryNotFound(
            "sin nombre concreto el paquete trae varios archivos".into(),
        ))
    }
}

/// Segunda pasada: lee acotado el primer archivo regular llamado `want`.
fn read_named_entry(tgz: &[u8], want: &str) -> Result<Vec<u8>> {
    let mut archive = open_archive(tgz);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let is_wanted = entry
            .path()?
            .file_name()
            .is_some_and(|name| name.to_string_lossy() == want);
        if !is_wanted {
            continue;
        }
        let mut bytes = Vec::new();
        entry
            .by_ref()
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(PkgError::TooLarge {
                item: want.to_string(),
                limit: MAX_BYTES,
            });
        }
        return Ok(bytes);
    }
    Err(PkgError::BinaryNotFound(want.to_string()))
}

fn open_archive(tgz: &[u8]) -> tar::Archive<flate2::read::GzDecoder<std::io::Cursor<&[u8]>>> {
    let decoder = flate2::read::GzDecoder::new(std::io::Cursor::new(tgz));
    tar::Archive::new(decoder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let actual = verify_sha256("x", b"abc", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
            .expect("verificar (mayúsculas en lo esperado)");
        assert_eq!(actual, sha256_hex(b"abc"));
        assert!(verify_sha256("x", b"abc", &"0".repeat(64)).is_err());
    }

    fn make_tgz(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (name, content, executable) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(content.len()).expect("tamaño"));
            header.set_mode(if *executable { 0o755 } else { 0o644 });
            header.set_cksum();
            builder
                .append_data(&mut header, *name, *content)
                .expect("append al tar");
        }
        builder
            .into_inner()
            .expect("cerrar tar")
            .finish()
            .expect("cerrar gzip")
    }

    #[test]
    fn extract_wanted_among_many() {
        let tgz = make_tgz(&[
            ("leeme.txt", b"hola", false),
            ("kibi", b"binario-kibi", true),
            ("otro", b"otro-binario", true),
        ]);
        let (name, bytes) = extract_binary(&tgz, Some("kibi")).expect("extraer kibi");
        assert_eq!(name, "kibi");
        assert_eq!(bytes, b"binario-kibi");
    }

    #[test]
    fn extract_wanted_missing_is_an_error() {
        let tgz = make_tgz(&[("kibi", b"binario", true)]);
        assert!(matches!(
            extract_binary(&tgz, Some("no-esta")),
            Err(PkgError::BinaryNotFound(_))
        ));
    }

    #[test]
    fn extract_without_name_picks_the_only_executable() {
        let tgz = make_tgz(&[
            ("leeme.txt", b"hola", false),
            ("herramienta", b"binario", true),
            ("datos.bin", b"datos", false),
        ]);
        let (name, bytes) = extract_binary(&tgz, None).expect("extraer el único ejecutable");
        assert_eq!(name, "herramienta");
        assert_eq!(bytes, b"binario");
    }

    #[test]
    fn extract_without_name_is_ambiguous_with_several_executables() {
        let tgz = make_tgz(&[("uno", b"1", true), ("dos", b"2", true)]);
        assert!(matches!(
            extract_binary(&tgz, None),
            Err(PkgError::BinaryNotFound(_))
        ));
    }
}
