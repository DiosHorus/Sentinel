# `focuslock` — Registro de Decisiones de Diseño y Arquitectura (ADR)

Este documento explica **todas las decisiones técnicas y de experiencia de usuario** tomadas para `focuslock`, las alternativas descartadas y **el motivo exacto** basado en la inspección real de tu máquina (`Garuda Linux`, `Kernel 6.18.67-1-lts`, `KDE Plasma 6 Wayland` + `Hyprland`, doble monitor `HDMI-A-1` + `eDP-1`, `AMD Radeon 680M + RX 6500M`, 14 GiB RAM).

---

## Índice Rápido de Decisiones

| ID | Área | Decisión Tomada | Alternativas Descartadas |
| :--- | :--- | :--- | :--- |
| **D-01** | Lenguaje y GUI | **Python 3.14 (`asyncio`) + `PyQt6`** | Rust + GTK/egui, Go, Bash scripts |
| **D-02** | Privilegios y Demonios | **Arquitectura dividida:** `focuslockd` (`systemd --user`) + `focuslock-guard` (`root` mínimo) | Todo como `root` o solo proceso de usuario sin guardián |
| **D-03** | IPC entre Componentes | **Unix Domain Socket (NDJSON)** + **D-Bus puntual para KWin** | Archivo compartido por *polling*, HTTP local, todo por D-Bus |
| **D-04** | Configuración | **TOML (`config.toml`)** usando `tomllib` nativo | JSON (sin comentarios), YAML (ambiguo y requiere deps) |
| **D-05** | Control de Ventanas | **Adaptador dual orientado a eventos:** KWin 6 JS Script + Sockets IPC de Hyprland | `xdotool`/`wmctrl` (rotos en Wayland), *polling* de `ps`/`/proc` |
| **D-06** | Acción de Bloqueo | **Minimizar (KWin) / Cuarentena *scratchpad* (Hyprland)**; cierre limpio solo por insistencia | `kill -9` / `SIGTERM` inmediato |
| **D-07** | Herramienta de Captura | **`spectacle -f -b -n` (en KDE)** y **`grim` (en Hyprland)** | PipeWire ScreenCast / `wf-recorder` / XDG Portal genérico |
| **D-08** | Formato Visual | **Mini-ráfaga de 3 capturas (`t=0s, +4s, +8s`) en WebP + metadatos de ventana** | 1 captura aislada o clip de video MP4 de 5s |
| **D-09** | Cobertura de Pantallas | **Capturar ambos monitores (`3840x1232` $\rightarrow$ `2304x739` WebP)** | Capturar únicamente el monitor con foco activo |
| **D-10** | Backend de IA | **Gemini 2.5 Flash en la nube** con *Structured Outputs* (interfaz abstraída) | Modelo multimodal local (Ollama/VLM) como opción primaria |
| **D-11** | Privacidad y Secretos | **RAM pura (`/dev/shm` `0700` + `finally`)** y **KDE Wallet (`keyring`)** | Carpeta `/tmp` en disco o API key en texto plano |
| **D-12** | Penalizaciones (`OFF_TASK`) | **Sistema gradual:** Strike 1 congela reloj; Strike 2+ congela + suma `+5 min` + minimiza | Castigo inmediato en el 1er fallo dudoso o solo avisar sin efecto |
| **D-13** | Puerta de Salida (`00:00`) | **Cruce con log `.jsonl`, máx. 3 intentos con IA + Fallback Offline estructurado** | Validación ciega sin historial o bloqueo infinito hasta que la IA diga sí |
| **D-14** | Control Web Extra | **Bloqueo `/etc/hosts` opcional + dominio canario DoH (`use-application-dns.net`)** | Extensión de navegador fácil de desactivar o `/etc/hosts` ingenuo sin DoH |
| **D-15** | Reloj y Anti-Brick | **Tiempo activo monótono (`active_time`) sin tocar `sudo`/TTY** | Tiempo de reloj de pared (`end_time`) o bloquear `sudo`/TTYs |
| **D-16** | Escape Hatch de Emergencia | **Validación IA del motivo ($\le 8\text{ s}$) + respaldo offline de `30 s` + confirmación simple** | Reto tedioso de 64 caracteres + 60s fijos, o botón libre sin filtro |

---

## Detalle de Cada Decisión y Por Qué se Tomó

### D-01: Python 3.14 (`asyncio`) + `PyQt6` como stack tecnológico principal
- **Decisión:** Implementar el demonio, la CLI y la interfaz gráfica de desbloqueo en Python 3.14 aprovechando las librerías nativas ya instaladas en tu sistema (`PyQt6`, `PIL`, `tomllib`, `keyring`, `dbus`/`jeepney`, `rich`, `click`).
- **Alternativas consideradas:**
  - *Rust:* Excelente rendimiento y binario único, pero obligaría a compilar bindings pesados de Qt6/GTK4-layer-shell, D-Bus, compresión WebP y KWallet para una app cuyo trabajo real ocurre por eventos cada varios segundos o minutos.
  - *Scripts en Bash:* Frágiles para mantener máquinas de estado asíncronas, manejo de errores de red, sockets JSON y ventanas modales anti-copiar/pegar.
- **Por qué se tomó:** En tu Garuda Linux **ya tienes preinstalados Python 3.14 y `PyQt6`** (el mismo toolkit nativo de KDE Plasma 6). Como la detección de ventanas es 100% por eventos (no hay bucles quemando CPU), Python consume 0.0% de CPU en reposo, nos permite iterar mucho más rápido y ofrece integración directa con KDE Wallet y Pillow en memoria.

---

### D-02: Separar el demonio de sesión (`systemd --user`) del guardián privilegiado (`root`)
- **Decisión:** El núcleo completo (`focuslockd`) corre como tu usuario (`UID 1000`) en `systemd --user`, mientras que un micro-servicio opcional de ~150 líneas (`focuslock-guard`) corre como `root` en Fase 4 únicamente para custodiar `/var/lib/focuslock/session.json`, vigilar que `focuslockd` siga vivo y editar `/etc/hosts`.
- **Alternativas consideradas:**
  - *Un único servicio monolítico corriendo como `root` (`UID 0`):* Muy común en X11 antiguo, pero **roto y peligroso en Wayland**.
  - *Solo un proceso de usuario sin guardián:* Fácil de detener con `systemctl --user stop` o editando `~/.local/share/focuslock/session.json`.
- **Por qué se tomó:**
  1. En Wayland, el compositor (`kwin_wayland` o `Hyprland`), el socket `wayland-1`, el bus D-Bus de sesión, `spectacle` y `KDE Wallet` viven estrictamente dentro de `/run/user/1000`. Hacer que un proceso `root` inyecte scripts en KWin, abra ventanas Qt6 y llame a una API externa con JSON aumenta innecesariamente la superficie de ataque y falla con permisos de XDG/PipeWire.
  2. Al aislar `root` en `focuslock-guard` (sin acceso a red ni IA), cumplimos el principio de **mínimo privilegio** y además podemos desarrollar y probar las Fases 1, 2 y 3 sin pedirte `sudo` ni una sola vez.

---

### D-03: Socket Unix (`NDJSON`) para CLI/UI y D-Bus solo para eventos de KWin 6
- **Decisión:** Usar `$XDG_RUNTIME_DIR/focuslock.sock` (`0600`) entre `focuslock` (CLI), `focuslock-ui` y `focuslockd`, y exponer un pequeño receptor D-Bus de sesión (`org.focuslock.Daemon`) para recibir avisos desde el script interno de KWin.
- **Alternativas consideradas:**
  - *Comunicación leyendo/escribiendo archivos JSON en disco:* Introduce condiciones de carrera (*race conditions*) y requiere *polling*.
  - *Servidor HTTP en `localhost:PORT`:* Cualquier página web abierta en tu navegador podría intentar hacer peticiones locales (riesgo CSRF/SSRF local) si no se blinda con tokens complejos.
- **Por qué se tomó:** Un socket Unix en `/run/user/1000/` hereda permisos del sistema de archivos del kernel (`0600`: ningún otro usuario ni navegador aislado sin acceso al socket puede tocarlo), tiene latencia sub-milisegundo y permite *streaming* bidireccional. Se añade el endpoint D-Bus exclusivamente porque el motor JS de KWin 6 provee la primitiva nativa `callDBus(...)` para empujar eventos hacia afuera sin *polling*.

---

### D-04: Formato TOML (`config.toml`) para perfiles y ajustes
- **Decisión:** Usar TOML en `~/.config/focuslock/config.toml`.
- **Alternativas consideradas:** JSON (no admite comentarios ni cadenas multilínea cómodas para `ai_guidelines`) y YAML (propenso a errores sutiles de indentación y requiere `PyYAML` externo).
- **Por qué se tomó:** Python 3.14 incluye `tomllib` en su librería estándar (cero dependencias), permite documentar tus perfiles con comentarios `#` y soporta bloques de texto multilínea `"""..."""` ideales para escribir reglas personalizadas para el supervisor IA.

---

### D-05: Adaptador dual nativo (KWin 6 JS Scripting + Sockets IPC de Hyprland)
- **Decisión:** Construir una interfaz `CompositorAdapter` con dos implementaciones reales: `KWin6Adapter` (usando `org.kde.kwin.Scripting` con la API de KWin 6 `workspace.windowActivated`) y `HyprlandAdapter` (usando `.socket2.sock` y `.socket.sock`).
- **Alternativas consideradas:**
  - *`xdotool` / `wmctrl`:* Aunque tienes `xdotool` instalado, en Wayland solo ve ventanas legadas bajo `Xwayland` y queda **ciego** ante apps Wayland nativas como Konsole, Kitty, Dolphin, Zen Browser o FireDragon.
  - *Matar procesos escaneando `/proc` cada segundo:* Consumo constante de CPU y no distingue si una app tiene foco o está en segundo plano (por ejemplo, procesos residentes o demonios).
- **Por qué se tomó:** En la inspección detectamos que **usas KDE Plasma 6 Wayland actualmente pero también tienes instalado Hyprland** en `/usr/share/wayland-sessions/`. Soportar ambos mediante sus APIs nativas de eventos nos da reacción en `<1 ms`, 0% de CPU en reposo y continuidad total incluso si cierras sesión en Plasma y entras en Hyprland a mitad de un bloqueo.

---

### D-06: Minimizar / Enviar a Scratchpad en vez de matar procesos (`SIGKILL`)
- **Decisión:** Ante una app prohibida, KWin 6 la fuerza a `window.minimized = true` (y Hyprland la envía a `special:focuslock_quarantine`), devolviendo el foco a la última app permitida. Solo si insistes 3 veces seguidas en 20 segundos se envía un cierre limpio (`closeWindow()`), **jamás `kill -9`**.
- **Alternativas consideradas:** Ejecutar `killall` o `os.kill(pid, SIGKILL)` en cuanto se detecta el proceso.
- **Por qué se tomó:** Si antes de empezar `focuslock start` dejaste abierto un documento sin guardar en LibreOffice, una partida o un chat con un borrador a medias, un `kill -9` destruiría tu trabajo o corrompería archivos SQLite. Minimizar/aislar instantáneamente en el evento de foco hace **físicamente imposible interactuar con la ventana**, sin perder un solo byte de tus datos. Además, añadimos herencia `transientFor` y una Lista Blanca Inmutable de Sistema (`plasmashell`, `polkit`, `xdg-desktop-portal-kde`, `kwalletd6`) para no romper jamás diálogos de contraseñas o de "Guardar archivo".

---

### D-07: `spectacle -f -b -n` en KDE Plasma 6 y `grim` en Hyprland para capturas silenciosas
- **Decisión:** Usar `spectacle -f -b -n -o /dev/shm/...` cuando corres bajo KWin 6 y `grim /dev/shm/...` cuando corres bajo Hyprland.
- **Alternativas consideradas:**
  - *Usar `grim` para todo:* Falla en KDE Plasma 6 porque KWin no expone el protocolo `wlr-screencopy` a clientes arbitrarios por política de seguridad.
  - *Llamar directamente a `org.kde.KWin.ScreenShot2` por D-Bus desde Python:* KWin 6 restringe esa interfaz exclusivamente a binarios cuyo `.desktop` del sistema tenga `X-KDE-DBUS-Restricted-Interfaces=org.kde.KWin.ScreenShot2` (como `/usr/bin/spectacle`).
  - *Portales XDG ScreenCast / PipeWire:* Muestran un diálogo interactivo de confirmación pidiendo elegir pantalla y colocan un icono de grabación activo en la bandeja de KDE.
- **Por qué se tomó:** `spectacle` ya viene instalado y autorizado por KWin 6 en tu sistema; al invocarlo con `-f` (escritorio completo), `-b` (segundo plano sin GUI) y `-n` (`--nonotify`), realiza la captura de forma **100% silenciosa, sin popups y sin iconos delatores**. En Hyprland, `grim` logra exactamente lo mismo de forma nativa.

---

### D-08: Mini-ráfaga de 3 capturas (`t=0s, +4s, +8s`) frente a 1 foto o clip de video
- **Decisión:** Capturar 3 fotogramas separados por 4 segundos (ventana de observación de 8 segundos), comprimidos en RAM a WebP (`calidad 75`), acompañados del título/clase de las ventanas visibles.
- **Alternativas consideradas:**
  - *1 sola captura estática:* Muy propensa a falsos positivos injustos (si justo en ese segundo cambiabas de pestaña, buscabas un error en Google o pasabas sobre la portada de YouTube antes de abrir un tutorial).
  - *Clip de video de 5 segundos (`gpu-screen-recorder` / PipeWire):* En KDE Wayland dispara el portal de ScreenCast y el icono rojo de grabación en la bandeja del sistema (arruinando el factor sorpresa del intervalo aleatorio), pesa ~10 veces más al subir y despierta el codificador de video de tu GPU.
- **Por qué se tomó:** Tres fotogramas en 8 segundos le dan a la IA **contexto temporal real** (ve si un video no relacionado se está reproduciendo, si estás haciendo *scroll* en redes o si en cambio pasaste de Google a leer documentación técnica en 4 segundos), pesando apenas ~420 KB en total, sin icono de grabación en KDE y por menos de `\$0.01 USD` la hora.

---

### D-09: Capturar ambos monitores (`HDMI-A-1` + `eDP-1`) en una sola imagen reescalada
- **Decisión:** Capturar el área combinada de tus dos pantallas (`3840x1232`) por defecto y reescalarla en memoria con Pillow a `2304x739` WebP (dejando `capture_monitors = "active"` como opción configurable).
- **Alternativas consideradas:** Capturar solo el monitor activo (`spectacle -m`).
- **Por qué se tomó:** Al inspeccionar `kscreen-doctor -o` vimos que tienes **dos monitores 1080p activos en paralelo** (`HDMI-A-1` a 180Hz y `eDP-1` a 144Hz). Si solo capturásemos el monitor activo, sería trivial hacer trampa dejando el cursor quieto sobre VS Code en `HDMI-A-1` mientras ves una serie o YouTube a pantalla completa en `eDP-1`. A `2304x739`, el texto de código y pestañas sigue siendo perfectamente legible para Gemini Vision en ambas pantallas sin inflar el consumo de tokens.

---

### D-10: Gemini 2.5 Flash en la nube como motor primario (con interfaz adaptable)
- **Decisión:** Usar `gemini-2.5-flash` con *Structured Outputs* (`response_schema` JSON) como proveedor por defecto, detrás de una clase abstracta `VisionProvider` por si en el futuro deseas conectar otro endpoint.
- **Alternativas consideradas:** Ejecutar un modelo de visión local (ej. `Qwen2.5-VL-7B` o `Llama-3.2-Vision` vía Ollama con ROCm).
- **Por qué se tomó:** En tu sistema tienes 14 GiB de RAM total (con ~10 GiB ya en uso habitual por KDE, navegador e IDE) y una GPU dedicada `RX 6500M` (gama de 4 GB VRAM) + `Radeon 680M` compartida. Levantar un VLM local capaz de entender código y dos pantallas simultáneas consumiría entre 4 y 7 GiB de RAM/VRAM, ralentizando tu PC justo cuando intentas trabajar. En cambio, Gemini 2.5 Flash responde en ~2.5 segundos, consume 0 MB de tu VRAM y cuesta menos de 1 centavo de dólar por hora (o gratis bajo cuota de AI Studio).

---

### D-11: Capturas efímeras 100% en `/dev/shm` y API Key en KDE Wallet
- **Decisión:** Guardar imágenes temporalmente solo en `/dev/shm/focuslock_1000/` (`0700`) dentro de un bloque `try ... finally` que hace `unlink` inmediato, prohibir datos sensibles en el prompt de resumen textual y guardar la API key en KDE Wallet mediante `keyring`.
- **Alternativas consideradas:** Usar `/tmp` o `~/.cache` (en algunas configuraciones o tras hibernación puede tocar disco o tener permisos menos obvios) y poner la API key en `config.toml`.
- **Por qué se tomó:** Tu `/dev/shm` es un `tmpfs` en RAM pura con **7.3 GiB libres**: garantiza cero desgaste del SSD NVMe y borrado instantáneo al eliminar el descriptor o apagar el equipo. Y como ya tienes `keyring` + `kwallet-query` instalados, guardar la clave en KDE Wallet evita exponer tu API key en archivos de configuración o repositorios Git.

---

### D-12: Penalizaciones graduales (Congelar reloj primero, sumar tiempo en reincidencia)
- **Decisión:**
  - Si la IA duda (`confidence < 0.75` o 1 solo frame ambiguo) $\rightarrow$ `UNCERTAIN`, **sin castigo**, re-chequeo silencioso en `45–75 s`.
  - **1er `OFF_TASK` confirmado:** Alerta crítica y **congela el reloj (`PAUSED_OFF_TASK`)** con re-chequeos cada `60–90 s` hasta que vuelvas a trabajar.
  - **2do `OFF_TASK` y siguientes:** Congela el reloj + **suma `+5 min`** + minimiza la ventana distractora.
- **Alternativas consideradas:** Sumar `+10 min` al primer fallo sin margen, o limitarse a mostrar una notificación sin tocar el temporizador.
- **Por qué se tomó:** Si solo muestras una notificación, el reloj sigue descontando mientras procrastinas y el sistema pierde toda fuerza psicológica. Pero si sumas minutos extra agresivamente en el primer tropiezo, cualquier borde gris genera frustración. **Congelar el reloj en el Strike 1** es impecablemente justo: *"mientras no trabajes, el tiempo no avanza ni un segundo"*, reservando los `+5 min` y el minimizado forzoso para cuando reincides conscientemente.

---

### D-13: Puerta de Salida cruzada con log `.jsonl`, tope de 3 intentos y Fallback Offline
- **Decisión:** Al llegar a `00:00`, pasar a `LOCKED_PENDING_EXPLANATION`, cruzar tu explicación contra el log `.jsonl` de toda la sesión (sin soplar el contenido del log si fallas), limitar a un **máximo de 3 intentos con IA** y activar automáticamente un **validador offline (250 caracteres + 25 palabras únicas + 60s de reflexión)** si falla internet o la cuota de la API.
- **Alternativas consideradas:**
  - *Evaluar la explicación sin pasarle el log de capturas:* Permitiría inventar cualquier resumen genérico de Python sin haber hecho nada relacionado.
  - *Exigir aprobación de la IA sin límite de intentos ni modo offline:* Riesgo real de quedarte bloqueado si se corta el Wi-Fi en el minuto 59, si se agota la cuota `429` o si el LLM se pone quisquilloso.
- **Por qué se tomó:** Cruzar la explicación con los ~12 resúmenes visuales detecta al instante si estás inventando otra tarea, mientras que el tope de 3 intentos y el fallback offline garantizan al 100% que **ningún fallo externo ni alucinación del modelo pueda secuestrar tu sesión**.

---

### D-14: `/etc/hosts` atómico + dominio canario `use-application-dns.net` como complemento
- **Decisión:** Mantener una lista opcional `blocked_domains` por perfil gestionada atómicamente en `/etc/hosts`, incluyendo `0.0.0.0 use-application-dns.net` y limpieza automática de arranque en `focuslock-guard`.
- **Alternativas consideradas:**
  - *Confiar únicamente en el Supervisor IA para todo:* Deja abierta la fricción cero ante reflejos musculares (`Ctrl+T` $\rightarrow$ `x.com` / `tiktok.com`) en los minutos entre capturas.
  - *Editar `/etc/hosts` sin contemplar DNS-over-HTTPS (DoH):* En tus navegadores instalados (**FireDragon, LibreWolf, Zen Browser, Firefox**), DoH viene frecuentemente activo y **se salta `/etc/hosts` por completo**.
- **Por qué se tomó:** Combinar `/etc/hosts` para sitios 100% ocio (`tiktok`, `x`, `twitch`) + IA para sitios mixtos (`youtube`, `reddit`) ofrece lo mejor de ambos mundos: bloqueo instantáneo de tentaciones puras y criterio inteligente para tutoriales y foros técnicos. Incluir el dominio canario oficial de Mozilla (`use-application-dns.net`) asegura que FireDragon, Zen y LibreWolf respeten `/etc/hosts` durante la sesión sin tocar tus perfiles de navegador.

---

### D-15: Temporizador de tiempo activo (`active_time`) y filosofía Anti-Brick (sin tocar `sudo`/TTY)
- **Decisión:**
  1. Contar **segundos reales de sesión activa** (pausando el descuento si apagas el PC, suspendes la laptop o bloqueas la pantalla con `Meta+L`).
  2. **No bloquear nunca `sudo`, `pkexec` ni el cambio de TTY (`Ctrl+Alt+F3`).**
  3. Incluir el flag `--dev-timeout` en pruebas para forzar un autodesbloqueo limpio garantizado pasado un techo corto de seguridad.
- **Alternativas consideradas:**
  - *Guardar una hora fija de fin (`end_timestamp = 11:30`):* Permite hacer trampa apagando el PC o dejándolo bloqueado en `Meta+L` durante una hora.
  - *Bloquear `sudo` o deshabilitar TTYs para "máxima seguridad antitrampas":* Extremadamente peligroso en una distro *rolling release* como Garuda Linux.
- **Por qué se tomó:** Si KWin o un driver gráfico llegara a colgarse durante una sesión, tener acceso a `Ctrl+Alt+F3` y `sudo` (o a `focuslock emergency-unlock` en TTY) es la diferencia entre recuperar tu sistema de inmediato o tener que arrancar desde un USB Live para reparar tu PC.

---

### D-16: Escape Hatch de Emergencia evaluado por IA ($\le 8\text{ s}$) con respaldo de `30 s` + confirmación
- **Decisión (ajustada y aprobada por el usuario):**
  1. Eliminar el reto mecánico de escribir 64 caracteres aleatorios y la espera fija de 60 segundos.
  2. Mostrar un campo breve donde explicas a la IA el **motivo real de la emergencia**:
     - Si la IA confirma en $\le 8\text{ segundos}$ que es una razón válida y coherente (imprevisto real, llamada urgente, necesidad de salir, bloqueo técnico genuino — rechazando excusas de procrastinación como *"ya me aburrí"* o texto aleatorio *"asdf"*), **desbloquea al instante**.
  3. **Respaldo Anti-Brick automático:** Si no hay conexión a internet, aún no hay clave/IA activa (como en el MVP local de Fase 1) o la API tarda **más de 8 segundos**, entra automáticamente una **espera corta de `30 segundos` + confirmación simple** (`[s/N]` / botón confirmar).
- **Alternativas consideradas:**
  - *Espera fija de 60s + transcribir 64 caracteres sin copiar/pegar:* Penaliza innecesariamente una emergencia real (cuando de verdad necesitas usar la PC ya mismo) con una tarea mecánica frustrante.
  - *Botón de abortar instantáneo sin evaluación:* Demasiado fácil de pulsar por impulso de aburrimiento.
- **Por qué se tomó:** Pedir explicar el motivo ante la IA frena en seco las excusas impulsivas (*"ya me cansé"*) con fricción cognitiva honesta, pero **respeta tu tiempo cuando tienes una urgencia real** liberando el equipo en pocos segundos; y el *timeout* duro de 8 segundos con respaldo local de 30 segundos garantiza que ningún corte de red ni latencia de la API te deje bloqueado.
