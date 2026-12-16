# Arquitectura de coli-utils

## Objetivo

Tener un lugar único para las utilidades de consola de ColiOS, empezando por
un getty pequeño y auditable que permita que `login` funcione de verdad sobre
la consola serie (`/dev/ttyS0`) o una VT (`/dev/tty1`).

## Piezas

### `coli-tty`

Librería sin conocimiento de autenticación. Expone operaciones seguras:

- `Tty::open(path)`: abre `O_RDWR | O_NOCTTY | O_CLOEXEC`.
- `Tty::is_tty()`: comprueba `isatty(3)`.
- `Tty::attach_stdio()`: `dup2` a 0, 1 y 2; conserva la terminal y evita que
  `Drop` la cierre.
- `ensure_session()`: `setsid(2)`; si Horust ya creó la sesión, acepta el
  `EPERM` únicamente cuando `getsid(0) == getpid()`.
- `acquire_controlling_terminal(fd, steal)`: `ioctl(TIOCSCTTY)`.
- `close_inherited_fds()`: `close_range(2)` con fallback a `/proc/self/fd`.

El módulo `sys.rs` es el único con `unsafe`. Cada bloque tiene un comentario
`SAFETY` que explica por qué el descriptor y los argumentos son válidos.

### `coli-getty`

Binario de composición:

```text
cli.rs       argumentos (clap) y conversión a Config
config.rs    validación de TTY/login, autodetección y TERM
banner.rs    prioridad: --no-banner > --banner > --banner-file > /etc/coli/banner > builtin
app.rs       check / run
error.rs     errores tipados con thiserror
main.rs      parseo, salida y código de error
```

## Secuencia de arranque

```text
Horust (PID 1)
  │  spawn como root, stdio al log/consola de Horust
  ▼
coli-getty
  │  open("/dev/ttyS0", O_RDWR|O_NOCTTY|O_CLOEXEC)
  │  isatty(fd) == 1
  │  dup2(fd, 0), dup2(fd, 1), dup2(fd, 2)
  │  ensure_session()      (Horust ya hizo setsid; se tolera EPERM)
  │  ioctl(0, TIOCSCTTY, 0)
  │  close_range(3, ...)
  │  write(banner)
  │  Command::new("/usr/bin/login").env("TERM", ...).exec()
  ▼
login (uutils/shadow, glibc + PAM)
  │  prompt "coli login:"
  │  PAM servicio "login" → pam_unix → /etc/shadow
  │  pam_open_session, utmp/wtmp
  │  setgid(1000), setuid(1000), setgroups(...)
  ▼
Brush (shell de login, argv[0] = "-brush")
  │  HOME=/home/coli, SHELL=/usr/bin/brush, USER/LOGNAME=coli
  │  sudo / su / exit
  ▼
login cierra la sesión PAM y registra el logout
  ▼
Horust reinicia coli-getty → nuevo prompt de login
```

### `coli-chkpwd` (`unix_chkpwd`)

Binario setgid `root:shadow 2755` que sustituye al helper de C de
Linux-PAM. `pam_unix` lo ejecuta con el pipe como stdin y se queda con
su código de salida; en `chkexpiry` lee además una línea de stdout con
los días restantes. Contrato completo, tabla de códigos y desviaciones
en `crates/coli-chkpwd/README.md`.

```text
app.rs       orden del C: argc/TTY (sleep 10) → identidad → opción
cli.rs       argv manual: usuario + nullok|nonull|chkexpiry
pam.rs       códigos PAM (SystemErr = 4, no 3)
identity.rs  uid real != 0 y nombre distinto → setregid/setreuid + chequeo
password.rs  pipe: NUL/\n/\r/EOF, tope 512, reintento EINTR
shadow.rs    passwd x/##user → getspnam; si no, el campo de passwd
expiry.rs    sp_* → código + días (puro; espejo de check_shadow_expiry)
verify.rs    vacío/bloqueado → crypt_r → comparar en tiempo constante
secret.rs    contraseña/hash con borrado al salir de alcance
sys.rs       único unsafe: NSS _r con ERANGE acotado, crypt_r, ids, read fd0
```

A diferencia del getty, este crate **no** usa clap ni thiserror: el
protocolo exige silencio y argc exacto, y sus «errores» son códigos de
salida, no mensajes. Se compila glibc dinámico (`-lcrypt` vía
`#[link(name = "crypt")]`, `libnss_files` por dlopen en runtime), nunca
musl estático.

### `coli-pkg` (`coli`)

Gestor de paquetes mínimo: binario a `<prefix>/bin` y registro
clave=valor en `<prefix>/lib/coli/installed/` (instalar es copiar un
binario verificado, sin ejecutar nada del paquete).

```text
cli.rs       argumentos clap (prefix/yes globales) y subcomandos
config.rs    prefijo y confirmación, con precedencia flag > env > default
app.rs       dispatch, resolución de la release, confirmación, comandos
download.rs  HTTPS (rustls) acotada, sha256, extracción de un binario
github.rs    parseo de spec y de la release, elección musl > gnu
install.rs   escritura atómica, registro, list/remove validados
names.rs     validación única de nombres de paquete/binario
error.rs     errores tipados con contexto
main.rs      parsea, construye Config y delega en app
```

Decisiones:

- **Solo GitHub, estilo `go install pkg@versión`:** la única fuente es
  una release de GitHub ya compilada por su proyecto
  (`github:owner/repo[@versión]`). No hay catálogo que mantener, ni
  `update`/`search`, ni compilación en local: cada proyecto mantiene
  su propia release y `coli` solo la descarga verificada.
- **Verificación siempre:** se exige el `digest` sha256 que publica la
  API para el asset elegido (sin digest no se instala) y se verifica
  antes de instalar.
- **Topes durante la lectura:** descarga y entrada extraída se leen con
  `take(MAX+1)` para que un servidor o un tarball no agoten memoria;
  la extracción busca el binario en dos pasadas sin coleccionar el
  tarball entero.
- **Musl estático:** `ureq` va con rustls (sin OpenSSL del sistema) para
  que `coli` corra en la imagen sin cierre de librerías; lo instala el
  `01` en `/usr/bin/coli`.

## Decisiones

### ¿Por qué getty y login separados?

Es el modelo clásico de Unix y permite reutilizar un `login` ya auditado. El
getty no debe saber de contraseñas ni de PAM: su superficie de ataque es
mínima. `login` es el que necesita privilegios y PAM.

### ¿Por qué `exec` y no un hijo?

El getty no necesita supervisar a `login`: Horust ya supervisa el servicio. Al
hacer `exec`, el PID del getty se convierte en `login`, se ahorra un proceso y
las señales de Horust llegan directamente a `login`. Cuando `login` termina,
Horust ve la salida y relanza el getty.

### ¿Por qué `O_NOCTTY`?

Si el proceso ya es líder de sesión y abre una TTY sin `O_NOCTTY`, el kernel
puede asignársela como controladora antes de que hayamos hecho `setsid`. Con
`O_NOCTTY` controlamos el orden: primero `setsid`, después `TIOCSCTTY`.

### ¿Por qué `setsid` dentro del getty y no en Horust?

Porque la sesión debe tener exactamente la TTY de esta consola como terminal
controladora. Horust es un supervisor genérico; no debe saber de TTYs.

En la práctica Horust **sí** llama `setsid(2)` en su `exec` wrapper, así que el
getty arranca como líder de sesión. Por eso `ensure_session()` tolera `EPERM`
solo si `getsid(0) == getpid()`: no se puede llamar `setsid` dos veces, pero
tampoco hace falta.

Ojo con las pruebas manuales: una shell interactiva con control de trabajos
suele poner el comando en su propio grupo de procesos, así que el getty sería
líder de grupo pero no de sesión y `setsid` fallaría. Para probarlo a mano hay
que lanzarlo como `setsid ./coli-getty ...` (o desde otro padre que ya haya
creado la sesión).

### ¿Por qué `close_range`?

Horust puede pasar descriptores de log o de su socket. `login` y el shell del
usuario no los necesitan. Cerrarlos antes de `exec` evita fugas y reduce la
superficie de ataque. Si el kernel no tiene `close_range(2)`, se recorre
`/proc/self/fd`.

### ¿Por qué el banner es opcional?

En un arranque automatizado (test de boot) el banner no debe romper el parser
del log. En una consola interactiva sí es útil. La precedencia permite
desactivarlo con `--no-banner` o cambiarlo sin recompilar.

## Manejo de errores

Todos los errores son tipados (`GettyError` / `TtyError`) y se imprimen en
stderr con el prefijo `coli-getty:`. Si el getty falla antes de `exec`,
Horust lo relanza según su política. No se usa `panic!`, `unwrap` ni `expect`
en código de producción.

## Pruebas

- Unitarias: prioridad del banner, autodetección de TTY con un predicado,
  parser de argumentos.
- Integración: `--help` y `--check --tty /dev/null` (debe rechazar una no-TTY).
- En la VM: `coli-getty --check`, luego el boot real con `login`.

## Futuro

- `coli-login`: si el `login` de shadow no es suficiente, reutilizar
  `coli-tty` y `pam-rs`.
- `coli-session`: entorno, límites y grupos.
- `coli-passwd`: cambio de contraseña con el mismo stack PAM.
- Termios/baudios configurables para hardware serie real.
