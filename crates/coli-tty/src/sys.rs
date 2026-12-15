//! Llamadas al sistema Linux.
//!
//! Este es el único módulo del crate con `unsafe`. Cada función es un
//! envoltorio delgado y seguro sobre una llamada POSIX; la seguridad se
//! justifica en cada bloque.

use std::io;
use std::os::fd::RawFd;

/// `isatty(3)`.
pub(super) fn isatty(fd: RawFd) -> bool {
    // SAFETY: isatty solo inspecciona el descriptor; no hay memoria en juego.
    unsafe { libc::isatty(fd) == 1 }
}

/// Duplica `fd` sobre stdin, stdout y stderr.
pub(super) fn attach_stdio(fd: RawFd) -> io::Result<()> {
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: `fd` está abierto y es propiedad del llamante; dup2 solo
        // duplica el descriptor sobre un destino válido.
        if unsafe { libc::dup2(fd, target) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// `setsid(2)`.
pub(super) fn setsid() -> io::Result<()> {
    // SAFETY: setsid no recibe punteros ni tiene precondiciones de memoria.
    if unsafe { libc::setsid() } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Indica si el proceso ya es líder de su sesión (`getsid(0) == getpid()`).
pub(super) fn is_session_leader() -> bool {
    // SAFETY: getsid/getpid solo consultan el estado del proceso; no tocan
    // memoria del llamante.
    unsafe { libc::getsid(0) == libc::getpid() }
}

/// `ioctl(fd, TIOCSCTTY, arg)`.
pub(super) fn tiocsctty(fd: RawFd, steal: bool) -> io::Result<()> {
    let arg: libc::c_int = if steal { 1 } else { 0 };
    // SAFETY: TIOCSCTTY espera un entero como tercer argumento; `fd` está
    // abierto y el argumento no es un puntero.
    if unsafe { libc::ioctl(fd, libc::TIOCSCTTY, arg) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Cierra todos los descriptores desde `first` en adelante.
pub(super) fn close_inherited(first: u32) -> io::Result<()> {
    #[cfg(target_arch = "x86_64")]
    {
        // close_range(2) es la syscall 436 en x86_64. Pedirla por número evita
        // depender de una función glibc/musl que puede no existir en el rootfs.
        const SYS_CLOSE_RANGE: libc::c_long = 436;

        // SAFETY: la syscall close_range recibe tres enteros y no toca memoria
        // del proceso. first <= u32::MAX y el kernel valida los límites.
        let result = unsafe {
            libc::syscall(
                SYS_CLOSE_RANGE,
                first as libc::c_ulong,
                u64::MAX,
                0 as libc::c_ulong,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOSYS) {
            return Err(error);
        }
    }

    // Kernel sin close_range: recorrer /proc/self/fd. El descriptor del
    // directorio se cierra cuando termina el bucle `for`.
    close_proc_fds(first)
}

fn close_proc_fds(first: u32) -> io::Result<()> {
    let entries = std::fs::read_dir("/proc/self/fd")?;
    let mut fds = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(fd) = name.parse::<u32>() else {
            continue;
        };
        if fd >= first {
            fds.push(fd);
        }
    }

    for fd in fds {
        // SAFETY: cerrar un descriptor heredado es seguro; EBADF (por ejemplo,
        // el fd del directorio ya cerrado) no afecta al resto.
        unsafe {
            libc::close(fd as libc::c_int);
        }
    }
    Ok(())
}
