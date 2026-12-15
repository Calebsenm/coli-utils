//! Único módulo con `unsafe` del crate, como `sys.rs` de `coli-tty`.
//!
//! Cada función pública es un envoltorio seguro: valida entradas
//! (CString sin NUL interior, buffers acotados), copia todo lo que
//! devuelve NSS a buffers propios y borra los intermedios. Nada de
//! punteros crudos sale de aquí.
//!
//! Fuera de Linux hay stubs que responden «sin datos»: permiten correr
//! los tests de la lógica pura en cualquier host; el binario real solo
//! se construye para `x86_64-unknown-linux-gnu` (glibc, NSS y libcrypt
//! dinámicos, igual que el helper de C).

use std::io;

use crate::secret::SecretBytes;

/// Entrada de passwd ya copiada a buffers propios.
pub(super) struct PasswdEntry {
    /// `pw_name`.
    pub(super) name: Vec<u8>,
    /// `pw_passwd` (el campo tal cual: `x`, `##user` o un hash). Viaja
    /// como secreto porque cuando no hay shadow ese campo *es* el hash.
    pub(super) passwd: SecretBytes,
}

/// Campos copiados de una `passwd` de NSS, cada uno si no era NULL.
///
/// Existe para poder copiar solo el nombre (como el `getuidname` del C)
/// en una búsqueda por uid sin exigir que `pw_passwd` venga relleno.
#[cfg(target_os = "linux")]
struct CopiedPasswd {
    name: Option<Vec<u8>>,
    passwd: Option<Vec<u8>>,
}

/// Entrada de shadow ya copiada a buffers propios.
pub(super) struct ShadowEntry {
    /// `sp_pwdp`, como secreto: nunca sale de alcance sin borrarse.
    pub(super) hash: SecretBytes,
    /// `sp_lstchg`.
    pub(super) last_change: i64,
    /// `sp_min`.
    pub(super) min_days: i64,
    /// `sp_max`.
    pub(super) max_days: i64,
    /// `sp_warn`.
    pub(super) warn_days: i64,
    /// `sp_inact`.
    pub(super) inactive_days: i64,
    /// `sp_expire`.
    pub(super) expire_days: i64,
}

// --- stdin / identidad ------------------------------------------------------

/// ¿El stdin es una terminal? (el C lo usa para rechazar el uso manual).
#[cfg(target_os = "linux")]
pub(super) fn is_stdin_tty() -> bool {
    // SAFETY: isatty solo inspecciona el descriptor 0; no toca memoria.
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn is_stdin_tty() -> bool {
    false
}

/// Lee un trozo del fd 0 sin búfer intermedio.
///
/// Directo con `read(2)`, como el C, para que la contraseña no quede
/// copiada en el búfer interno de `std::io::Stdin` fuera de nuestro
/// control de borrado. `EINTR` llega como error y lo reintenta
/// `password::read_password`.
#[cfg(target_os = "linux")]
pub(super) fn read_stdin(buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `buffer` es válido para escribir `buffer.len()` bytes
    // durante la llamada; el fd 0 es el pipe de pam_unix.
    let read = unsafe {
        libc::read(
            libc::STDIN_FILENO,
            buffer.as_mut_ptr().cast::<libc::c_void>(),
            buffer.len(),
        )
    };
    if read < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(read as usize)
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_stdin(buffer: &mut [u8]) -> io::Result<usize> {
    use std::io::Read;

    std::io::stdin().lock().read(buffer)
}

/// `getuid()`.
#[cfg(target_os = "linux")]
pub(super) fn real_uid() -> u32 {
    // SAFETY: getuid no tiene precondiciones de memoria.
    unsafe { libc::getuid() }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn real_uid() -> u32 {
    0
}

/// `geteuid()`.
#[cfg(target_os = "linux")]
pub(super) fn effective_uid() -> u32 {
    // SAFETY: geteuid no tiene precondiciones de memoria.
    unsafe { libc::geteuid() }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn effective_uid() -> u32 {
    0
}

/// `getgid()`.
#[cfg(target_os = "linux")]
pub(super) fn real_gid() -> u32 {
    // SAFETY: getgid no tiene precondiciones de memoria.
    unsafe { libc::getgid() }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn real_gid() -> u32 {
    0
}

/// `getegid()`.
#[cfg(target_os = "linux")]
pub(super) fn effective_gid() -> u32 {
    // SAFETY: getegid no tiene precondiciones de memoria.
    unsafe { libc::getegid() }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn effective_gid() -> u32 {
    0
}

/// `setregid(real, effective)`.
#[cfg(target_os = "linux")]
pub(super) fn setregid(real: u32, effective: u32) -> io::Result<()> {
    // SAFETY: setregid recibe dos enteros; no hay memoria en juego.
    if unsafe { libc::setregid(real, effective) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn setregid(_real: u32, _effective: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "las llamadas de identidad solo existen en Linux",
    ))
}

/// `setreuid(real, effective)`.
#[cfg(target_os = "linux")]
pub(super) fn setreuid(real: u32, effective: u32) -> io::Result<()> {
    // SAFETY: setreuid recibe dos enteros; no hay memoria en juego.
    if unsafe { libc::setreuid(real, effective) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn setreuid(_real: u32, _effective: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "las llamadas de identidad solo existen en Linux",
    ))
}

/// `setegid(effective)`.
#[cfg(target_os = "linux")]
pub(super) fn setegid(effective: u32) -> io::Result<()> {
    // SAFETY: setegid recibe un entero; no hay memoria en juego.
    if unsafe { libc::setegid(effective) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn setegid(_effective: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "las llamadas de identidad solo existen en Linux",
    ))
}

/// `seteuid(effective)`.
#[cfg(target_os = "linux")]
pub(super) fn seteuid(effective: u32) -> io::Result<()> {
    // SAFETY: seteuid recibe un entero; no hay memoria en juego.
    if unsafe { libc::seteuid(effective) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn seteuid(_effective: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "las llamadas de identidad solo existen en Linux",
    ))
}

// --- NSS: passwd y shadow ---------------------------------------------------

/// `getpwnam_r` con búfer que crece ante `ERANGE`, acotado a 64 KiB.
#[cfg(target_os = "linux")]
pub(super) fn lookup_passwd_by_name(name: &[u8]) -> Option<PasswdEntry> {
    use std::ffi::CString;

    let c_name = CString::new(name).ok()?;
    lookup_passwd_copied_with(|pwd, buf, buflen, result| {
        // SAFETY: `c_name`, `pwd`, `buf` y `result` son válidos durante
        // la llamada y `buflen` es el tamaño real de `buf`; NSS escribe
        // la entrada en `pwd`/`buf` o devuelve un código de error, y
        // deja `*result` en NULL si no hay usuario.
        unsafe { libc::getpwnam_r(c_name.as_ptr(), pwd, buf, buflen, result) }
    })
    .and_then(|copied| match (copied.name, copied.passwd) {
        (Some(name), Some(passwd)) => Some(PasswdEntry {
            name,
            passwd: SecretBytes::from_vec(passwd),
        }),
        _ => None,
    })
}

/// Solo el nombre de `uid` (`getpwuid_r` + copiar `pw_name`), como el
/// `getuidname` del C: no exige que `pw_passwd` venga relleno.
#[cfg(target_os = "linux")]
pub(super) fn lookup_passwd_name_by_uid(uid: u32) -> Option<Vec<u8>> {
    lookup_passwd_copied_with(|pwd, buf, buflen, result| {
        // SAFETY: mismo contrato que en `lookup_passwd_by_name`; `uid`
        // es un entero sin punteros asociados.
        unsafe { libc::getpwuid_r(uid, pwd, buf, buflen, result) }
    })
    .and_then(|copied| copied.name)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn lookup_passwd_by_name(_name: &[u8]) -> Option<PasswdEntry> {
    None
}

#[cfg(not(target_os = "linux"))]
pub(super) fn lookup_passwd_name_by_uid(_uid: u32) -> Option<Vec<u8>> {
    None
}

/// `getspnam_r` con búfer que crece ante `ERANGE`, acotado a 64 KiB.
#[cfg(target_os = "linux")]
pub(super) fn lookup_shadow_by_name(name: &[u8]) -> Option<ShadowEntry> {
    use std::ffi::CString;

    let c_name = CString::new(name).ok()?;
    lookup_shadow_with(|spwd, buf, buflen, result| {
        // SAFETY: `c_name`, `spwd`, `buf` y `result` son válidos durante
        // la llamada y `buflen` es el tamaño real de `buf`; NSS escribe
        // la entrada en `spwd`/`buf` o devuelve un código de error, y
        // deja `*result` en NULL si no hay usuario.
        unsafe { libc::getspnam_r(c_name.as_ptr(), spwd, buf, buflen, result) }
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn lookup_shadow_by_name(_name: &[u8]) -> Option<ShadowEntry> {
    None
}

/// Tamaño inicial del búfer NSS y su tope (una línea de passwd/shadow
/// legítima no se acerca; el tope corta líneas corruptas o infinitas).
#[cfg(target_os = "linux")]
const NSS_BUFFER_INITIAL: usize = 1024;
#[cfg(target_os = "linux")]
const NSS_BUFFER_MAX: usize = 64 * 1024;

/// Siguiente tamaño tras un `ERANGE`; `None` si ya se llegó al tope.
#[cfg(target_os = "linux")]
fn next_buffer_size(size: usize) -> Option<usize> {
    if size >= NSS_BUFFER_MAX {
        None
    } else {
        Some(size.saturating_mul(2).min(NSS_BUFFER_MAX))
    }
}

/// Bucle de crecimiento para las llamadas `_r` de passwd.
///
/// `call` recibe punteros a la estructura destino, al búfer, a su
/// longitud y al resultado, y devuelve el código de error (0 en éxito),
/// exactamente la firma de las funciones `_r` de libc.
#[cfg(target_os = "linux")]
fn lookup_passwd_copied_with<F>(mut call: F) -> Option<CopiedPasswd>
where
    F: FnMut(
        *mut libc::passwd,
        *mut libc::c_char,
        libc::size_t,
        *mut *mut libc::passwd,
    ) -> libc::c_int,
{
    use zeroize::Zeroize;

    let mut size = NSS_BUFFER_INITIAL;
    loop {
        let mut buf = vec![0u8; size];
        // SAFETY: una `passwd` a cero (punteros NULL, enteros 0) es un
        // valor válido; NSS la sobrescribe entera si encuentra al usuario.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();

        let rc = call(
            std::ptr::addr_of_mut!(pwd),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            std::ptr::addr_of_mut!(result),
        );
        if rc == libc::ERANGE {
            buf.as_mut_slice().zeroize();
            size = next_buffer_size(size)?;
            continue;
        }
        if rc != 0 || result.is_null() {
            buf.as_mut_slice().zeroize();
            return None;
        }
        // SAFETY: rc == 0 y `result` no es NULL, así que NSS dejó una
        // entrada válida en `pwd` cuyos strings viven en `buf`, que
        // sigue vivo hasta después de copiarlos.
        let copied = copy_passwd_fields(&pwd);
        buf.as_mut_slice().zeroize();
        return Some(copied);
    }
}

/// Copia `pw_name`/`pw_passwd` de una `passwd` de NSS, cada uno si el
/// puntero no es NULL (sin exigir ninguno de los dos).
#[cfg(target_os = "linux")]
fn copy_passwd_fields(pwd: &libc::passwd) -> CopiedPasswd {
    CopiedPasswd {
        name: copy_cstring(pwd.pw_name),
        passwd: copy_cstring(pwd.pw_passwd),
    }
}

/// Bucle de crecimiento para `getspnam_r`; mismo patrón que passwd.
#[cfg(target_os = "linux")]
fn lookup_shadow_with<F>(mut call: F) -> Option<ShadowEntry>
where
    F: FnMut(*mut libc::spwd, *mut libc::c_char, libc::size_t, *mut *mut libc::spwd) -> libc::c_int,
{
    use zeroize::Zeroize;

    let mut size = NSS_BUFFER_INITIAL;
    loop {
        let mut buf = vec![0u8; size];
        // SAFETY: una `spwd` a cero (punteros NULL, enteros 0) es un
        // valor válido; NSS la sobrescribe entera si encuentra al usuario.
        let mut spwd: libc::spwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::spwd = std::ptr::null_mut();

        let rc = call(
            std::ptr::addr_of_mut!(spwd),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            std::ptr::addr_of_mut!(result),
        );
        if rc == libc::ERANGE {
            buf.as_mut_slice().zeroize();
            size = next_buffer_size(size)?;
            continue;
        }
        if rc != 0 || result.is_null() {
            buf.as_mut_slice().zeroize();
            return None;
        }
        // SAFETY: rc == 0 y `result` no es NULL; la entrada está en
        // `spwd` y sus strings en `buf`, vivo hasta copiarlos abajo.
        let entry = copy_shadow(&spwd);
        buf.as_mut_slice().zeroize();
        return entry;
    }
}

/// Copia una `spwd` de NSS: hash como secreto y campos `sp_*` como i64.
#[cfg(target_os = "linux")]
fn copy_shadow(spwd: &libc::spwd) -> Option<ShadowEntry> {
    Some(ShadowEntry {
        // Un `sp_pwdp` nulo descarta la entrada: el C lo trata como
        // «sin hash», que `shadow` mapea a ShadowUnavailable.
        hash: SecretBytes::from_vec(copy_cstring(spwd.sp_pwdp)?),
        last_change: spwd.sp_lstchg,
        min_days: spwd.sp_min,
        max_days: spwd.sp_max,
        warn_days: spwd.sp_warn,
        inactive_days: spwd.sp_inact,
        expire_days: spwd.sp_expire,
    })
}

/// Copia un `char*` de NSS a un `Vec<u8>` propio; `None` si es nulo.
#[cfg(target_os = "linux")]
fn copy_cstring(ptr: *const libc::c_char) -> Option<Vec<u8>> {
    use std::ffi::CStr;

    if ptr.is_null() {
        return None;
    }
    // SAFETY: el llamante garantiza que `ptr` apunta a un string C
    // válido y terminado en NUL mientras dura esta llamada (en NSS,
    // strings dentro del búfer que aún no se borró).
    Some(unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec())
}

// --- crypt_r (libcrypt) -----------------------------------------------------

/// `struct crypt_data` de libxcrypt (la `libcrypt.so.1` de Ubuntu):
/// 384 + 384 + 512 + 767 + 1 + 30720 = 32768 bytes. Se define aquí
/// porque el crate `libc` no expone `crypt_r` (vive en `-lcrypt`, no en
/// libc). Solo se toca con `initialized == 0`, como pide `crypt_r(3)`.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // libcrypt escribe los campos; nosotros no los leemos
#[repr(C)]
struct CryptData {
    output: [libc::c_char; 384],
    setting: [libc::c_char; 384],
    input: [libc::c_char; 512],
    reserved: [libc::c_char; 767],
    initialized: libc::c_char,
    internal: [libc::c_char; 30720],
}

#[cfg(target_os = "linux")]
#[link(name = "crypt")]
extern "C" {
    #[link_name = "crypt_r"]
    fn crypt_r_ffi(
        key: *const libc::c_char,
        salt: *const libc::c_char,
        data: *mut CryptData,
    ) -> *mut libc::c_char;
}

/// `crypt_r(password, salt)` con el `crypt_data` a cero, como el C.
///
/// Devuelve el hash calculado como secreto. `None` si la entrada no cabe
/// en un `CString` (NUL interior) o si libcrypt falla; en ambos casos el
/// llamante lo trata como contraseña incorrecta, nunca como éxito.
#[cfg(target_os = "linux")]
pub(super) fn crypt_r(password: &[u8], salt: &[u8]) -> Option<SecretBytes> {
    use std::ffi::{CStr, CString};

    let key = CString::new(password).ok()?;
    let Ok(setting) = CString::new(salt) else {
        wipe_cstring(key);
        return None;
    };
    // SAFETY: `CryptData` solo contiene arrays de c_char; todo a cero es
    // válido y deja `initialized == 0`, que es lo que crypt_r exige.
    let mut data: Box<CryptData> = Box::new(unsafe { std::mem::zeroed() });

    // SAFETY: `key` y `setting` viven hasta el fin de la llamada; `data`
    // está a cero (initialized == 0, como exige crypt_r) y es exclusivo.
    let result = unsafe { crypt_r_ffi(key.as_ptr(), setting.as_ptr(), &mut *data) };
    // SAFETY (cuando no es NULL): `result` es el string C que crypt_r
    // dejó en `data.output`, válido mientras `data` siga vivo; se copia
    // en el acto y `data` se borra justo después.
    let computed = if result.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(result) }.to_bytes().to_vec())
    };
    wipe_crypt_data(&mut data);
    // Las copias en heap de la contraseña y el salt tambien se borran:
    // el C pasaba los punteros originales sin duplicar.
    wipe_cstring(key);
    wipe_cstring(setting);
    computed.map(SecretBytes::from_vec)
}

/// Borra el buffer de un `CString` (copia de contraseña o salt) antes de
/// liberarlo: un `CString` propio no se borra al caer.
#[cfg(target_os = "linux")]
fn wipe_cstring(value: std::ffi::CString) {
    use zeroize::Zeroize;

    let mut bytes = value.into_bytes_with_nul();
    bytes.as_mut_slice().zeroize();
}

/// Borra un `crypt_data` usado (contiene trabajo intermedio y el hash).
#[cfg(target_os = "linux")]
fn wipe_crypt_data(data: &mut CryptData) {
    // SAFETY: `data` es una referencia válida y exclusiva a un objeto de
    // `size_of::<CryptData>()` bytes; se sobrescribe entera con ceros.
    unsafe {
        std::ptr::write_bytes(
            std::ptr::addr_of_mut!(*data).cast::<u8>(),
            0,
            std::mem::size_of::<CryptData>(),
        )
    };
}

#[cfg(not(target_os = "linux"))]
pub(super) fn crypt_r(_password: &[u8], _salt: &[u8]) -> Option<SecretBytes> {
    None
}
