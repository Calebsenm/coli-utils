//! Lectura de la contraseña desde el pipe de `pam_unix`.
//!
//! Contrato con el padre: escribe la contraseña tecleada seguida de un
//! byte NUL y cierra el pipe. El C (`pam_read_passwords`) solo corta en
//! NUL y descarta lo que llega sin NUL al EOF; aquí se aceptan además
//! `\n` y `\r` como terminadores y el EOF devuelve lo leído. Es una
//! desviación deliberada y acotada: con `pam_unix` real siempre llega el
//! NUL, así que el resultado es idéntico; la diferencia solo se ve en la
//! invocación manual (`printf 'coli' | unix_chkpwd coli nonull`),
//! que así funciona como se espera en las pruebas. Está documentada en el
//! README del crate.
//!
//! El tope es `PAM_MAX_RESP_SIZE` (512 bytes), igual que en el C.

use std::io::{self, ErrorKind, Read};

use zeroize::Zeroize;

use crate::secret::SecretBytes;

/// Tamaño máximo aceptado de contraseña (`PAM_MAX_RESP_SIZE`).
pub const MAX_PASSWORD_LEN: usize = 512;

/// Lector sin búfer sobre el fd 0 (el pipe de `pam_unix`).
///
/// Implementa `Read` delegando en `sys::read_stdin`, así el núcleo
/// [`read_password`] sigue probándose con cursores en los tests y en
/// producción no hay copia intermedia en un búfer de std.
pub struct StdinReader;

impl Read for StdinReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        crate::sys::read_stdin(buffer)
    }
}

const READ_CHUNK: usize = 128;

/// Devuelve el prefijo hasta el primer terminador (`NUL`, `\n` o `\r`).
///
/// Función pura: es la pieza testeable sin pipes ni FFI.
pub fn truncate_at_terminator(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|byte| matches!(byte, 0 | b'\n' | b'\r'))
        .unwrap_or(bytes.len());
    &bytes[..end]
}

/// Lee una contraseña de `reader` hasta un terminador o el EOF.
///
/// - Reintenta ante `EINTR` (`ErrorKind::Interrupted`).
/// - Trunca a [`MAX_PASSWORD_LEN`] bytes.
/// - Ante un error de lectura distinto de `EINTR` devuelve la contraseña
///   vacía, como el C: lo leído a medias se borra y no se verifica un
///   prefijo parcial.
/// - El búfer de trabajo se borra tras cada lectura y el resultado viaja
///   en [`SecretBytes`] (se borra al salir de `verify`).
pub fn read_password(reader: &mut impl Read) -> SecretBytes {
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        if out.len() >= MAX_PASSWORD_LEN {
            break;
        }
        match reader.read(&mut chunk) {
            // EOF: lo acumulado es la contraseña (ver nota del módulo).
            Ok(0) => break,
            Ok(read) => {
                let piece = truncate_at_terminator(&chunk[..read]);
                let room = MAX_PASSWORD_LEN - out.len();
                out.extend_from_slice(&piece[..piece.len().min(room)]);
                let terminated = piece.len() < read;
                chunk.as_mut_slice().zeroize();
                if terminated || out.len() >= MAX_PASSWORD_LEN {
                    break;
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {
                chunk.as_mut_slice().zeroize();
                continue;
            }
            Err(_) => {
                chunk.as_mut_slice().zeroize();
                out.as_mut_slice().zeroize();
                out.clear();
                return SecretBytes::from_vec(out);
            }
        }
    }
    SecretBytes::from_vec(out)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read};

    use super::*;

    #[test]
    fn truncate_cuts_at_each_terminator() {
        assert_eq!(truncate_at_terminator(b"coli\0resto"), b"coli");
        assert_eq!(truncate_at_terminator(b"coli\nresto"), b"coli");
        assert_eq!(truncate_at_terminator(b"coli\r\n"), b"coli");
        assert_eq!(truncate_at_terminator(b"coli"), b"coli");
        assert_eq!(truncate_at_terminator(b""), b"");
        assert_eq!(truncate_at_terminator(b"\0coli"), b"");
        assert_eq!(truncate_at_terminator(b"\n"), b"");
    }

    fn read(bytes: &[u8]) -> Vec<u8> {
        let mut input: &[u8] = bytes;
        read_password(&mut input).as_slice().to_vec()
    }

    #[test]
    fn reads_until_nul_newline_or_eof() {
        assert_eq!(read(b"coli\0"), b"coli");
        assert_eq!(read(b"coli\n"), b"coli");
        assert_eq!(read(b"coli\r\n"), b"coli");
        assert_eq!(read(b"coli"), b"coli");
        assert_eq!(read(b""), b"");
        assert_eq!(read(b"\0"), b"");
        // Lo que sigue al primer terminador se ignora, como en el C.
        assert_eq!(read(b"coli\0basura"), b"coli");
    }

    #[test]
    fn caps_at_512_bytes() {
        let mut input = vec![b'a'; 600];
        input.push(0);
        let password = read(&input);
        assert_eq!(password.len(), MAX_PASSWORD_LEN);
        assert!(password.iter().all(|byte| *byte == b'a'));
    }

    #[test]
    fn reads_across_chunks() {
        // Más largo que el búfer de lectura: debe juntar los trozos.
        let mut input = vec![b'b'; 300];
        input.push(0);
        assert_eq!(read(&input).len(), 300);
    }

    #[test]
    fn cursor_reader_behaves_the_same() {
        let mut cursor = Cursor::new(b"coli\0".to_vec());
        let password = read_password(&mut cursor);
        assert_eq!(password.as_slice(), b"coli");
    }

    /// Lector que falla con `EINTR` una vez antes de entregar datos.
    struct InterruptedOnce<'a> {
        data: &'a [u8],
        interrupted: bool,
    }

    impl Read for InterruptedOnce<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let mut data = self.data;
            data.read(buf)
        }
    }

    #[test]
    fn retries_on_eintr() {
        let mut reader = InterruptedOnce {
            data: b"coli\0",
            interrupted: false,
        };
        let password = read_password(&mut reader);
        assert_eq!(password.as_slice(), b"coli");
    }

    /// Lector que siempre falla: la contraseña debe quedar vacía.
    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "sin pipe"))
        }
    }

    #[test]
    fn read_error_returns_empty_password() {
        let mut reader = FailingReader;
        let password = read_password(&mut reader);
        assert!(password.as_slice().is_empty());
    }

    /// Entrega un trozo sin terminador y luego falla: no debe quedar ni
    /// un prefijo parcial ni NULs con longitud.
    struct PartialThenFailReader {
        sent: bool,
    }

    impl Read for PartialThenFailReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.sent {
                self.sent = true;
                let partial = b"partial-s9n-terminador";
                buf[..partial.len()].copy_from_slice(partial);
                return Ok(partial.len());
            }
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "corte a medias"))
        }
    }

    #[test]
    fn partial_read_then_error_returns_empty_password() {
        let mut reader = PartialThenFailReader { sent: false };
        let password = read_password(&mut reader);
        assert!(password.as_slice().is_empty());
    }
}
