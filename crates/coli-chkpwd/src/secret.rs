//! Bytes secretos (contraseña tecleada, hash de `/etc/shadow`, resultado de
//! `crypt_r`) que se borran de memoria al salir de alcance.
//!
//! Es el único tipo que transporta secreto entre módulos: la contraseña y
//! los hashes nunca viajan como `String`/`Vec<u8>` pelados, para que ningún
//! camino de salida olvide limpiarlos.

use zeroize::Zeroize;

/// Bytes secretos con borrado seguro al destruirse.
///
/// No implementa `Debug` a propósito: ningún log debe imprimir un secreto.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Envuelve bytes ya copiados a un buffer propio.
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Vista de solo lectura para comparar o pasar a `crypt_r`.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // Sobrescribe el contenido antes de liberar el buffer. La longitud
        // se conserva hasta el drop del `Vec`, pero el contenido ya es 0.
        self.0.as_mut_slice().zeroize();
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    use super::*;

    #[test]
    fn exposes_the_wrapped_bytes() {
        let secret = SecretBytes::from_vec(b"coli".to_vec());
        assert_eq!(secret.as_slice(), b"coli");
        assert_eq!(SecretBytes::from(b"clave".to_vec()).as_slice(), b"clave");
    }

    #[test]
    fn zeroize_clears_the_buffer() {
        let mut secret = SecretBytes::from_vec(b"coli".to_vec());
        secret.0.as_mut_slice().zeroize();
        assert_eq!(secret.as_slice(), [0u8; 7]);
    }
}
