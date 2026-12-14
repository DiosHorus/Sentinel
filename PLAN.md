# `focuslock` — Documento de Diseño Técnico Completo

> **Estado:** Diseño Aprobado (v1.1 — Listo para implementación de Fase 1)  
> **Objetivo:** Bloqueador temporal de productividad para Linux (Wayland) con lista blanca de aplicaciones, supervisión visual aleatoria por IA en RAM y puerta de salida validada mediante explicación cruzada con evidencia de sesión.

---

## Paso 1: Informe de Inspección de tu Entorno Real

Antes de tomar cualquier decisión de diseño, se inspeccionó tu sistema actual (`Garuda-horus`) para garantizar compatibilidad nativa al 100% sin depender de herramientas obsoletas de X11:

| Categoría | Hallazgo en tu sistema | Implicación directa en el diseño |
| :--- | :--- | :--- |
| **Distro y Kernel** | **Garuda Linux** (base Arch rolling), Kernel `6.18.67-1-lts` (`x86_64`) | Soporte moderno de `systemd`, Python `3.14.10`, Rust `1.100.1` y paquetes al día. |
| **Hardware y RAM** | CPU 12 hilos, GPU híbrida AMD (`Radeon 680M` + `RX 6400/6500M`), 14 GiB RAM, **`/dev/shm` (`tmpfs`) de 7.5 GiB** (7.3 GiB libres) | `/dev/shm` permite almacenar y procesar ráfagas de capturas 100% en RAM sin tocar jamás el SSD NVMe. Usar API en la nube evita quitarle VRAM/RAM a tus sesiones de programación. |
| **Monitores** | **Doble monitor activo:** `HDMI-A-1` (`1920x1080@180Hz` en `0,0`) + `eDP-1` (`1920x1080@144Hz` en `1920,152`). Área total: `3840x1232` (`Scale: 1`) | Capturar solo el monitor activo dejaría un punto ciego enorme en el segundo monitor. Debemos capturar el escritorio completo (`3840x1232`) y reescalarlo en RAM. |
| **Servidor Gráfico y Compositores** | **Wayland** (`wayland-1` + `Xwayland :0`). Sesión actual: **KDE Plasma 6 (`kwin_wayland`)**. También tienes instalado **Hyprland** (`hyprland.desktop`, `hyprctl`) | `xdotool` **no sirve** para ventanas Wayland nativas. El motor de ventanas debe tener adaptadores nativos para **KWin 6 (Scripting JS + D-Bus)** y **Hyprland (Sockets IPC)**. |
| **Capturas Silenciosas** | Instalados: `spectacle`, `grim`, `slurp`, `gpu-screen-recorder`, `ffmpeg`, `magick` y Python `PIL` (Pillow). (`wf-recorder` no instalado) | En **KDE Plasma 6**, `spectacle -f -b -n -o /dev/shm/...` está autorizado en `org.kde.KWin.ScreenShot2` y captura **sin popup, sin sonido y sin icono en bandeja**. En **Hyprland**, `grim` captura en `<30 ms` sin popups. |
| **Stack DNS** | `NetworkManager` + `systemd-resolved` activos (`stub-resolv.conf`), `/etc/nsswitch.conf` consulta `resolve` y `files` | `/etc/hosts` funciona a nivel SO, pero tus navegadores basados en Firefox (`Zen`, `FireDragon`, `LibreWolf`) suelen activar DNS-over-HTTPS (DoH): requiere incluir el dominio canario `use-application-dns.net`. |
| **Apps Reales Detectadas** | **Trabajo/Estudio:** `code` (VS Code), `antigravity`, `konsole`, `kitty`, `foot`, `okular`, `LibreOffice`, `dolphin`. **Navegadores:** `Zen` (Flatpak `app.zen_browser.zen`), `FireDragon`, `LibreWolf`, `Firefox`, `Falkon`. **Distracciones típicas instaladas:** `discord`, `telegram`, `steam`, `osu!`, `Sober`/`Vinegar` (Roblox), `Modrinth` (Minecraft), `RetroArch`, `Spotify`. | Los perfiles de ejemplo (`python`, `estudio`) usarán los `resourceClass` y `desktopFileName` reales de tus aplicaciones nativas y Flatpak. |
| **Librerías y Seguridad ya instaladas** | Python `3.14` con **`PyQt6`**, **`PySide6`**, `PIL`, `dbus`, `jeepney`, `tomllib`, `rich`, `click`, `requests`, **`keyring`**, `cryptography`, `kwallet-query`, `secret-tool`, `notify-send`, `kdialog` | Podemos construir tanto el demonio como la ventana modal nativa Qt6 (`PyQt6`) y guardar la API key en **KDE Wallet** casi sin instalar dependencias pesadas nuevas. |

---

## Paso 2: Diseño Técnico Completo

### 1. Arquitectura General

#### 1.1 Lenguaje Recomendado: Python 3.14 (`asyncio` + `PyQt6`)
Se recomienda **Python 3.14** para todo el sistema (`focuslockd`, CLI `focuslock`, UI `focuslock-ui` y el guardián opcional `focuslock-guard`), gestionado en un entorno limpio con `pyproject.toml` (instalable vía `pipx` o `uv` / `venv` local):
- **Integración nativa ya presente en tu PC:** Ya cuentas con `PyQt6` (interfaz nativa de Plasma 6 Wayland para la Puerta de Salida), `PIL` (compresión WebP en memoria), `keyring` (KDE Wallet), `tomllib` (configuración TOML estándar), `dbus`/`jeepney` y `rich`/`click`.
- **Consumo casi nulo:** Al usar detección de ventanas **orientada a eventos** (señales de KWin / socket de eventos de Hyprland) en lugar de *polling* constante, el demonio consume **0.0% de CPU en reposo** y ~30 MB de RAM.
- **Un solo SDK adicional mínimo:** Solo se requiere `httpx` (o `google-genai`) para llamadas asíncronas con *timeouts* estrictos a la API de visión.

#### 1.2 Separación en Dos Niveles: Demonio de Usuario + Guardián Privilegiado Opcional
En Wayland existe una restricción arquitectónica crítica: **un servicio `root` (`UID 0`) no pertenece a tu sesión gráfica Wayland**, por lo que no tiene acceso limpio ni seguro a `WAYLAND_DISPLAY`, al bus D-Bus de usuario (`org.kde.KWin`), a `KWallet`, ni a `spectacle`/`grim`. Meter lógica de IA, red y GUI en `root` sería frágil e inseguro.

Por ello, `focuslock` separa responsabilidades en dos capas limpias:

1. **`focuslockd.service` (`systemd --user`, atado a `graphical-session.target`):**
   - Corre como tu usuario (`horus`, `UID 1000`) dentro de la sesión Wayland activa.
   - Ejecuta el control de ventanas (KWin 6 / Hyprland), el temporizador monotónico, las capturas silenciosas en `/dev/shm`, las consultas a la IA, las notificaciones `notify-send` y lanza la ventana `focuslock-ui` al llegar el reloj a cero.
   - Configurado con `Restart=always`, `RestartSec=1`, `StartLimitIntervalSec=0`. Funciona **100% sin `sudo`** desde la Fase 1 hasta la Fase 3.
2. **`focuslock-guard.service` (`systemd` de sistema como `root`, Fase 4 — Antitrampas y `/etc/hosts`):**
   - Micro-demonio mínimo (~150 líneas, **sin red, sin IA, sin GUI**), auditable de un vistazo.
   - Solo hace tres tareas que requieren `root`:
     1. Custodiar la copia autoritativa del estado de sesión en `/var/lib/focuslock/session.json` (`root:root`, `0644`: legible por `focuslockd`, pero **no borrable ni editable manualmente por el usuario** mientras haya sesión activa).
     2. Vigilar el latido (*heartbeat*) de `focuslockd.service`: si intentas hacer `systemctl --user stop focuslockd` durante una sesión activa, `focuslock-guard` lo levanta de nuevo en `<3 s`.
     3. Gestionar de forma atómica el bloque temporal en `/etc/hosts` y limpiarlo automáticamente al arrancar el PC si hubo un apagón.

```mermaid
flowchart TB
    subgraph UserSession["Sesión Gráfica Wayland (UID 1000 - horus)"]
        CLI["CLI: focuslock"]
        UI["Exit Gate UI: focuslock-ui (PyQt6)"]
        Daemon["Demonio: focuslockd (asyncio)"]
        KWin["KWin 6 Script JS / Hyprland IPC"]
        Cap["Capturador RAM: spectacle / grim -> /dev/shm"]
        Wallet["KDE Wallet / Secret Service"]
    end

    subgraph SystemRoot["Nivel Sistema (UID 0 - root, Fase 4)"]
        Guard["focuslock-guard.service"]
        StateRoot["/var/lib/focuslock/session.json"]
        Hosts["/etc/hosts (bloque atómico)"]
    end

    Cloud["API Visión / Texto (Gemini 2.5 Flash)"]

    CLI <-->|"Unix Socket JSON-RPC\n/run/user/1000/focuslock.sock"| Daemon
    UI <-->|"Unix Socket JSON-RPC"| Daemon
    KWin <-->|"D-Bus (KWin) o\nUnix Socket2 (Hyprland)"| Daemon
    Daemon --> Cap
    Daemon --> Wallet
    Daemon <-->|"HTTPS TLS (JSON Schema)"| Cloud
    Daemon <-->|"Unix Socket restringido\n/run/focuslock/guard.sock"| Guard
    Guard --> StateRoot
    Guard --> Hosts
```

#### 1.3 Comunicación entre Componentes (IPC)
- **CLI / UI $\leftrightarrow$ `focuslockd`:** Socket Unix de dominio en `$XDG_RUNTIME_DIR/focuslock.sock` (`/run/user/1000/focuslock.sock`, permisos `0600`) con protocolo JSON por líneas (`NDJSON`). Permite respuestas instantáneas y suscripción en vivo para barras de estado o la UI de desbloqueo.
- **KWin 6 Script $\rightarrow$ `focuslockd`:** Interfaz D-Bus de sesión `org.focuslock.Daemon` (`/Events`). Se usa D-Bus aquí porque el motor JavaScript interno de KWin dispone de la función nativa `callDBus(...)`, pero no de sockets Unix crudos.
- **`focuslockd` $\leftrightarrow$ `focuslock-guard`:** Socket Unix `/run/focuslock/guard.sock` con verificación de credenciales del kernel (`SO_PEERCRED` verificando `UID == 1000`). `focuslock-guard` rechaza cualquier comando de limpieza/parada si la sesión sigue activa salvo que venga firmado por el token de validación de salida o la autorización del *escape hatch*.

#### 1.4 Estructura de Carpetas del Proyecto
```text
focuslock/
├── pyproject.toml
├── PLAN.md
├── DECISIONES.md
├── config/
│   └── config.example.toml          # Plantilla con perfiles reales (python, estudio)
├── systemd/
│   ├── focuslockd.service           # Unidad systemd --user
│   └── focuslock-guard.service      # Unidad systemd system (Fase 4)
├── src/
│   └── focuslock/
│       ├── __init__.py
│       ├── cli.py                   # Comandos CLI (click + rich)
│       ├── config.py                # Carga y validación de config.toml
│       ├── models.py                # Estados de sesión, eventos y esquemas JSON
│       ├── daemon/
│       │   ├── server.py            # Loop principal asyncio, IPC Unix socket y D-Bus
│       │   ├── state_machine.py     # Máquina de estados + persistencia monótona
│       │   ├── power_monitor.py     # Detección de suspensión y bloqueo de pantalla
│       │   └── scheduler.py         # Planificador de capturas con jitter aleatorio
│       ├── compositors/
│       │   ├── base.py              # Interfaz abstracta CompositorAdapter
│       │   ├── kwin6.py             # Generador/cargador de script JS KWin 6 + D-Bus
│       │   ├── kwin_enforcer.js.tpl # Plantilla JS interna para KWin 6 (windowActivated)
│       │   └── hyprland.py          # Cliente asíncrono para .socket.sock y .socket2.sock
│       ├── capture/
│       │   ├── ephemeral.py         # Context manager RAM (/dev/shm) con borrado garantizado
│       │   └── backends.py          # Adaptadores spectacle (-f -b -n) y grim + Pillow WebP
│       ├── ai/
│       │   ├── base.py              # Interfaz VisionSupervisor & ExitEvaluator
│       │   ├── gemini.py            # Cliente Gemini Flash con Structured Outputs
│       │   ├── prompts.py           # Prompts blindados (privacidad + rúbricas)
│       │   └── secrets.py           # Lectura/escritura de API key en KWallet (keyring)
│       ├── ui/
│       │   └── exit_gate.py         # Ventana modal PyQt6 para explicación y escape hatch
│       └── guard/
│           ├── daemon.py            # Servicio mínimo root (estado protegido + watchdog)
│           └── hosts.py             # Escritura atómica y reconciliación de /etc/hosts
└── tests/
    ├── test_state_machine.py
    ├── test_prompts_schema.py
    └── test_hosts_atomic.py
```

---

### 2. Motor de Bloqueo de Aplicaciones (Lista Blanca)

#### 2.1 Detección y Control Fiable con 0% Polling en tus dos Compositores
`focuslockd` selecciona automáticamente el adaptador al arrancar según las variables de sesión (`HYPRLAND_INSTANCE_SIGNATURE` vs `XDG_CURRENT_DESKTOP=KDE`):

1. **En KDE Plasma 6 (`KWin6Adapter` — tu entorno actual):**
   - En KWin 6 (a diferencia de KWin 5), la API JS usa `workspace.windowList()`, `workspace.activeWindow`, `workspace.windowActivated` y `workspace.windowAdded`.
   - Al iniciar sesión de bloqueo, `focuslockd` genera en `/run/user/1000/focuslock/enforcer.js` un script JS con la lista blanca activa y lo inyecta dinámicamente mediante D-Bus:
     `org.kde.KWin /Scripting org.kde.kwin.Scripting.loadScript(path, "focuslock_enforcer")` + `start()`.
   - **Por qué esto es ideal:** El código corre **dentro del propio evento de foco de KWin**. En el instante exacto (`<1 ms`) en que abres o haces clic en Discord, Steam u osu!, KWin intercepta `windowActivated`/`windowAdded`, evalúa `window.resourceClass` y `window.desktopFileName`, aplica la acción correctiva y notifica a `focuslockd` por `callDBus(...)`. Consumo de CPU mientras trabajas en una ventana permitida: **cero absoluto**.
   - Al terminar y validar la sesión, `unloadScript("focuslock_enforcer")` limpia todo sin dejar rastro en la configuración de KDE.

2. **En Hyprland (`HyprlandAdapter` — tu entorno secundario instalado):**
   - `focuslockd` abre una conexión `asyncio` persistente a `$XDG_RUNTIME_DIR/hypr/$HYPRLAND_INSTANCE_SIGNATURE/.socket2.sock`.
   - Escucha en tiempo real los eventos `openwindow>>ADDR,WS,CLASS,TITLE` y `activewindowv2>>ADDR`.
   - Consulta detalles completos solo cuando aparece una ventana nueva (`hyprctl -j clients` vía `.socket.sock`) y ejecuta despachos instantáneos sobre el socket de control.

#### 2.2 Qué Acción Tomar ante una App No Permitida (Seguridad sin Pérdida de Datos)
Matar procesos (`kill -9` / `SIGTERM`) como primera reacción es **peligroso**: podrías perder un documento abierto sin guardar, corromper bases de datos locales o matar un binario compartido. Por ello se diseña una **respuesta escalonada y segura**:

| Nivel | Situación | Acción en KWin 6 (Plasma) | Acción en Hyprland | Por qué |
| :--- | :--- | :--- | :--- | :--- |
| **1. Bloqueo Suave (Por defecto)** | Se abre o enfoca una app fuera de la lista blanca (o ya estaba abierta al iniciar `focuslock start`). | `window.minimized = true` y devolver `workspace.activeWindow` a la última ventana permitida. | `dispatch movetoworkspacesilent special:focuslock_quarantine,address:0x...` (la oculta en un *scratchpad* invisible) y devuelve el foco. | **Cero pérdida de datos**, impide al 100% usar la app y al terminar la sesión tus ventanas previas siguen intactas. |
| **2. Cierre Limpio por Insistencia** | El usuario intenta desminimizar/abrir la misma app prohibida **3 veces en menos de 20 segundos** (configurable). | `window.closeWindow()` (evento estándar `xdg_toplevel.close`). | `dispatch closewindow address:0x...` | Pide cierre limpio (si había cambios sin guardar, el diálogo de guardado es transitorio; nunca hace `SIGKILL`). |
| **3. Modo Puerta de Salida (`00:00`)** | El reloj llega a cero y falta validar la explicación. | La lista blanca se reduce **solo a `focuslock-ui`** (+ diálogos críticos del sistema). Incluso VS Code, navegador y terminal se minimizan automáticamente. | Mueve o mantiene el foco forzado en `focuslock-ui` (capa flotante centrada/fullscreen). | Impide seguir navegando o usando la PC indefinidamente cuando el temporizador ya expiró. |

**Protección de procesos críticos del entorno gráfico (Lista Blanca Inmutable de Sistema):**
Nunca se bloquean ni minimizan:
1. Ventanas especiales del compositor: `desktopWindow`, `dock` (paneles de Plasma/Waybar), `splash`, `notification`, `criticalNotification`, `onScreenDisplay` (OSD de volumen/brillo), `popupWindow`.
2. Componentes esenciales del sistema: `plasmashell`, `org.kde.plasmashell`, `kded6`, `org.kde.polkit-kde-authentication-agent-1`, `hyprpolkitagent`, `xdg-desktop-portal-kde`, `xdg-desktop-portal-gtk`, `org.kde.kwalletd6`, `kscreenlocker_greet`, `hyprlock` y `focuslock-ui`.
3. **Herencia de diálogos hijos (`transientFor`):** Si VS Code o Zen Browser abren un selector de archivos ("Guardar como...", "Abrir carpeta") o una ventana modal de preferencias, KWin marca `window.transient == true` apuntando a `window.transientFor`. Si la ventana padre está permitida, **sus diálogos hijos heredan automáticamente el permiso**.

#### 2.3 Configuración de Perfiles Reutilizables (`~/.config/focuslock/config.toml`)
Cada perfil soporta coincidencias insensibles a mayúsculas tanto por `resourceClass` / `class` como por `desktopFileName` (de modo que un mismo perfil funciona idéntico en **KDE Plasma 6** y en **Hyprland**, incluyendo **Flatpaks** como tu Zen Browser `app.zen_browser.zen`). Además incluiremos el comando `focuslock detect-window` para que puedas hacer clic en cualquier app y ver su ID exacto.

```toml
[general]
language = "es"
default_duration = "60m"
timer_mode = "active_time"          # "active_time" (pausa en apagado/suspensión/bloqueo) | "wall_clock"
capture_monitors = "all"            # "all" (recomendado para tu setup HDMI-A-1 + eDP-1) | "active"

[supervisor]
enabled = true
provider = "gemini"
model = "gemini-2.5-flash"
interval_min_sec = 180              # 3 minutos
interval_max_sec = 420              # 7 minutos (promedio ~5 min)
burst_frames = 3                    # 3 capturas separadas por 4 segundos (t=0s, +4s, +8s)
burst_spacing_sec = 4
max_image_width = 2304              # Escala 3840x1232 -> 2304x739 WebP en RAM (~140 KB/frame)
confidence_threshold = 0.75

[penalties]
first_strike = "freeze_timer"       # Pausa el reloj hasta que un re-chequeo (60-90s) confirme vuelta al trabajo
repeat_strike_add_minutes = 5       # Desde el 2do strike: pausa el reloj + suma 5 min + minimiza ventana distractora
insistence_close_threshold = 3      # Cierre limpio si intentas abrir una app bloqueada 3 veces en 20s

[exit_gate]
max_ai_attempts = 3                 # Límite anti-rigidez antes de habilitar desbloqueo por reflexión + cooldown
offline_min_chars = 250             # Fallback si no hay internet al llegar a 00:00
offline_cooldown_sec = 60

[emergency]
ai_timeout_sec = 8                  # Tiempo máximo de espera a la IA antes de activar respaldo local
fallback_wait_sec = 30              # Espera corta + confirmación simple si no hay red o la API tarda >8s

[profiles.python]
description = "Programación y estudio de Python"
allowed_apps = [
    # Editores / IDEs instalados en tu sistema
    "code", "com.microsoft.VSCode",
    "antigravity", "antigravity-ide",
    # Terminales instaladas
    "konsole", "org.kde.konsole",
    "kitty", "foot", "footclient",
    # Navegadores (supervisados por IA)
    "zen", "app.zen_browser.zen",
    "firedragon", "org.garudalinux.firedragon",
    "firefox", "librewolf",
    # Utilidades de apoyo
    "dolphin", "org.kde.dolphin",
    "okular", "org.kde.okular",
]
blocked_domains = [
    "tiktok.com", "www.tiktok.com",
    "x.com", "twitter.com",
    "instagram.com", "www.instagram.com",
    "facebook.com", "www.facebook.com",
    "twitch.tv", "www.twitch.tv",
]
ai_guidelines = """
Se permite programar, usar la terminal, leer documentación técnica, foros de programación
(StackOverflow, GitHub, Reddit solo en hilos técnicos de Python/Linux), asistentes de IA
y tutoriales de YouTube estrictamente sobre Python o herramientas de desarrollo.
"""

[profiles.estudio]
description = "Lectura, apuntes e investigación académica"
allowed_apps = [
    "okular", "org.kde.okular",
    "libreoffice", "org.libreoffice.LibreOffice",
    "zen", "app.zen_browser.zen",
    "firedragon", "org.garudalinux.firedragon",
    "firefox", "librewolf",
    "dolphin", "org.kde.dolphin",
    "konsole", "org.kde.konsole", "kitty",
]
blocked_domains = [
    "tiktok.com", "www.tiktok.com",
    "x.com", "twitter.com",
    "instagram.com", "www.instagram.com",
    "twitch.tv", "www.twitch.tv",
]
ai_guidelines = "Permitido leer PDFs, tomar apuntes, investigar el tema declarado y ver clases/videos educativos del tema."
```

---

### 3. Supervisor IA en Tiempo Real (Capturas Aleatorias)

#### 3.1 Frecuencia con Aleatoriedad Impredecible (Jitter + Silencio Total)
- **Muestreo base:** Al iniciar la sesión (y tras cada chequeo normal `ON_TASK`), el próximo disparo se calcula con `random.uniform(180, 420)` (entre **3 y 7 minutos**, media matemática de **5.0 minutos**, ~12 chequeos por hora).
- **Por qué no puedes predecirlo ni "aprovechar huecos":**
  1. **Chequeos `ON_TASK` 100% invisibles:** Cuando estás trabajando bien, **no suena nada, no parpadea nada y no sale notificación**. Como nunca sabes en qué minuto ocurrió el chequeo anterior, **jamás existe una "ventana segura de 3 minutos"** para distraerte.
  2. **Probabilidad anti-patrón post-advertencia:** Cuando *sí* recibes una advertencia `OFF_TASK` (momento en que sabes que acaba de ocurrir una captura), el supervisor entra automáticamente en **modo verificación rápida (`60s–90s`)** hasta confirmar que volviste a la tarea, seguido de un 15% de probabilidad de *re-check* corto (`75s–130s`) antes de volver al rango de 3–7 minutos.

#### 3.2 Comparativa de Formatos de Captura: Imagen Simple vs. Mini-Ráfaga vs. Video

| Criterio | (a) 1 Captura Simple | (b) Mini-Ráfaga de 3 Capturas (`t=0s, +4s, +8s`) ✅ **RECOMENDADA** | (c) Clip de Video Corto (5s MP4) |
| :--- | :--- | :--- | :--- |
| **Precisión contextual** | **Baja/Media.** Muchos falsos positivos: si justo hacías `Alt+Tab`, buscabas en Google o pasabas sobre la portada de YouTube, 1 foto estática no distingue transición de 1s vs distracción real. | **Muy Alta.** En 8 segundos con 3 fotogramas la IA observa **evolución temporal**: si un video de entretenimiento avanza, si haces *scroll* en un feed o si solo abriste Google para entrar a la documentación. | **Muy Alta.** Movimiento continuo, pero aporta muy poca información extra respecto a 3 frames espaciados en 8 segundos para tareas de escritorio. |
| **Invisibilidad en KDE Wayland** | **100% invisible** (`spectacle -f -b -n`). | **100% invisible** (`spectacle -f -b -n` $\times 3$). Sin popups de XDG Portal ni icono en la bandeja del sistema. | **Problemático en Wayland.** PipeWire / `xdg-desktop-portal-kde` muestra diálogo de permiso de ScreenCast y **enciende un icono rojo de grabación en la bandeja de Plasma**, delatando exactamente cuándo te vigila. |
| **Peso en RAM / Subida** | ~140 KB (1 WebP `2304x739`). | **~420 KB total** (3 WebP `2304x739` en `/dev/shm`). | ~2.0–4.5 MB (codificación H.264/MP4 + *overhead* GPU/PipeWire). |
| **Velocidad total (captura + API)** | ~1.5–2.2 s | ~8 s de ventana silenciosa + **~2.3–3.2 s** de respuesta API. | 5 s de grabación + muxing + subida + procesado de video (~5–9 s de API). |
| **Costo estimado API (Gemini 2.5 Flash)** | ~600 tokens entrada (~`\$0.002` / hora). | **~1,500–1,900 tokens entrada** (~**`\$0.005` a `\$0.009` USD / hora**). | ~1,600–2,000 tokens entrada (~`\$0.006`–`\$0.010` / hora). |

> **Recomendación elegida:** **Opción (b) — Mini-ráfaga de 3 capturas (`t=0s, +4s, +8s`)** combinada con los **metadatos de texto de las ventanas visibles** (clase y título de la ventana activa en ambos monitores). Te da visión temporal de 8 segundos para eliminar falsos positivos, cuesta **menos de 1 centavo de dólar por hora**, pesa menos de medio megabyte en RAM y no activa jamás el indicador de grabación de PipeWire en KDE Plasma.

#### 3.3 Modelo de Visión, Gestión de API Key y Estimación Real de Costos
- **Modelo recomendado:** **`gemini-2.5-flash`** (configurable en `config.toml` a cualquier variante Flash actual/futura o un endpoint local compatible con OpenAI/Ollama).
  - Soporta **Structured Outputs (`response_schema`)**, garantizando JSON válido al 100% sin fallos de parseo.
- **Estimación de costo por hora de uso (12 ráfagas/hora $\times$ 3 imágenes WebP + validación final):**
  - Entrada por hora: $12 \times \approx 1{,}700\text{ tokens} + 1{,}500\text{ tokens (puerta de salida)} \approx 21{,}900\text{ tokens/hora}$.
  - Salida por hora: $12 \times \approx 110\text{ tokens} + 250\text{ tokens} \approx 1{,}570\text{ tokens/hora}$.
  - **Costo total real con Gemini 2.5 Flash:** **$\approx \text{\$}0.007\text{ a }\text{\$}0.011\text{ USD por hora}$** (es decir, **100 horas de estudio profundo cuestan ~`\$0.80 – \$1.00 USD`**; y si estás dentro del *free tier* de Google AI Studio con límites moderados de 12 RPM/RPH, el costo efectivo puede ser **`\$0.00`**).
- **Gestión segura de la API Key:**
  - Se guarda mediante `focuslock auth set-key` usando la librería `keyring` (ya instalada en tu Python 3.14), que la almacena cifrada directamente en tu **KDE Wallet / Secret Service** (`service="focuslock"`, `account="gemini_api_key"`).
  - Fallback opcional para sesiones TTY sin keyring: `~/.config/focuslock/secrets.env` exigiendo permisos `0600` estrictos (el demonio aborta la lectura si el archivo es legible por otros usuarios).

#### 3.4 Criterio de Evaluación (Prompting) y Penalizaciones Graduales
- **Estructura del Prompt del Supervisor:**
  - Recibe: (1) Tarea declarada exacta (*ej. "Estudiar decoradores y asyncio en Python"*), (2) `ai_guidelines` del perfil activo, (3) Metadatos de ventana activa/monitores en `t=0s, +4s, +8s`, y (4) Las 3 capturas ordenadas cronológicamente.
  - Devuelve estrictamente este esquema JSON:
    ```json
    {
      "verdict": "ON_TASK | OFF_TASK | UNCERTAIN",
      "confidence": 0.92,
      "activity_summary": "Editando código Python con asyncio.gather en VS Code (monitor HDMI-A-1) y consultando docs.python.org en Zen Browser (monitor eDP-1).",
      "distraction_reason": null
    }
    ```
  - **Regla anti-falsos-positivos:** Si solo 1 de los 3 fotogramas muestra una transición breve (buscador, cambio de pestaña) y los otros muestran trabajo real, o si `confidence < 0.75`, el veredicto pasa a `UNCERTAIN`: **no aplica castigo**, pero agenda automáticamente una nueva verificación silenciosa en `45–75 segundos`.
- **Consecuencias al confirmar `OFF_TASK` (`confidence >= 0.75`):**
  1. **1er Strike (Congelación inmediata del reloj + Alerta):**
     - Notificación crítica (`notify-send -u critical`): *"⚠️ Distracción detectada: [motivo breve de la IA]. Temporizador PAUSADO hasta confirmar que retomaste la tarea."*
     - El reloj pasa a estado `PAUSED_OFF_TASK` (no descuentas ni un segundo de tu meta mientras estés distraído) y programa re-evaluación cada `60–90 segundos` hasta obtener `ON_TASK`.
  2. **2do Strike y siguientes (Reincidencia en la misma sesión):**
     - Congela el reloj + **suma `+5 minutos` de penalización** al tiempo restante + si la distracción ocurre en el navegador teniendo el IDE/editor abierto, **minimiza automáticamente la ventana del navegador** para cortar el bucle de dopamina en seco.

#### 3.5 Privacidad Estricta y Limpieza Garantizada en RAM
1. **Solo vive en RAM (`tmpfs`):** Las capturas se escriben exclusivamente en `/dev/shm/focuslock_1000/batch_<uuid>_f{1,2,3}.webp` dentro de un directorio con permisos `0700` (solo tu usuario). **Cero escrituras al SSD NVMe**, imposible recuperar imágenes con herramientas forenses de disco.
2. **Borrado determinista (`try ... finally`):** Un gestor de contexto `EphemeralCaptureBatch` elimina (`os.unlink`) cada imagen inmediatamente tras recibir la respuesta HTTP (o en caso de timeout, excepción o `SIGTERM`). Además, al iniciar y cerrar `focuslockd` se purga `/dev/shm/focuslock_1000/`.
3. **Filtro de privacidad en el resumen textual:** El *system prompt* instruye explícitamente al modelo: *"PROHIBIDO transcribir contraseñas, tokens, claves API, correos personales, saldos o contenido de mensajes privados que pudieran aparecer incidentalmente; redacta únicamente un resumen funcional de 1 oración sobre la actividad académica/técnica observada."*
4. **Log acumulado de sesión (solo texto corto):** En `~/.local/share/focuslock/sessions/<session_id>.jsonl` solo queda una línea de ~180 bytes por chequeo (`timestamp`, `verdict`, `confidence`, `active_app`, `activity_summary`).

---

### 4. Puerta de Salida (Validación por Explicación)

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> ACTIVE: focuslock start
    ACTIVE --> PAUSED_OFF_TASK: IA detecta OFF_TASK (congela reloj)
    PAUSED_OFF_TASK --> ACTIVE: Re-chequeo confirma ON_TASK
    ACTIVE --> PAUSED_SYSTEM: Suspensión PC o Pantalla Bloqueada (Meta+L)
    PAUSED_SYSTEM --> ACTIVE: Despertar / Desbloqueo de pantalla
    ACTIVE --> LOCKED_PENDING_EXPLANATION: Reloj llega a 00:00
    LOCKED_PENDING_EXPLANATION --> LOCKED_PENDING_EXPLANATION: IA pide aclaración (intento 1..3)
    LOCKED_PENDING_EXPLANATION --> IDLE: IA aprueba explicación (o Fallback Offline)
    ACTIVE --> IDLE: Escape Hatch completado (ABORTED)
    LOCKED_PENDING_EXPLANATION --> IDLE: Escape Hatch completado (ABORTED)
```

#### 4.1 Interfaz al Llegar el Reloj a Cero (`LOCKED_PENDING_EXPLANATION`)
- Cuando `remaining_work_seconds == 0`, el sistema **no vuelve a `IDLE`**: entra en `LOCKED_PENDING_EXPLANATION` (persistido en disco inmediatamente; reiniciar el PC en este punto vuelve a abrir la Puerta de Salida).
- El adaptador de KWin 6 / Hyprland minimiza todas las aplicaciones de trabajo y abre **`focuslock-ui` (PyQt6)**:
  - Ventana modal nativa Wayland, siempre encima (`Qt.WindowType.WindowStaysOnTopHint`), con resumen de tu sesión (meta declarada, duración cumplida, conteo de chequeos `ON_TASK` / `OFF_TASK`).
  - Campo de texto multilínea: *"Explica con tus palabras qué hiciste, qué avanzaste o qué aprendiste durante esta sesión:"*.
  - Historial de diálogo en la misma ventana por si la IA te hace una repregunta puntual.
  - Si por cualquier fallo gráfico la ventana Qt no pudiera abrirse, `focuslock unlock` en terminal (`konsole`/`kitty` o TTY) permite completar exactamente el mismo flujo por CLI.

#### 4.2 Evaluación Cruzada con el Log Visual Acumulado
Al pulsar *"Validar y Desbloquear"*, `focuslockd` envía al modelo de texto (`gemini-2.5-flash`):
1. La meta declarada al inicio (*ej. "Estudiar decoradores y asyncio en Python durante 60m"*).
2. **La cronología completa en texto de las capturas de la sesión** (*ej. 11 resúmenes `ON_TASK` mostrando edición de `async def`, uso de `pytest` en Konsole y lectura de `docs.python.org/3/library/asyncio`*).
3. Tu explicación escrita (y respuestas previas si estás en el intento 2 o 3).

**Cómo detecta engaños sin volverse irracionalmente estricta:**
- **Caso A — Invención contradictoria (* Rechazo + Repregunta sin soplar la respuesta*):**
  - Si el log visual muestra 60 minutos editando una API en FastAPI y tú escribes *"Estuve estudiando árboles binarios y SQL"*, la IA detecta la contradicción.
  - **Importante:** En su repregunta, la IA **no te revela el log completo** (para que no copies y pegues su pista), sino que responde: *"Los registros de actividad de la sesión no coinciden con árboles binarios ni SQL; muestran trabajo práctico en otro tipo de proyecto Python en VS Code y pruebas en terminal. Describe qué estuviste construyendo realmente."*
- **Caso B — Explicación demasiado vaga (*Pide detalle puntual*):**
  - Si escribes *"Estudié Python y aprendí mucho"*, la IA responde con **una sola pregunta concreta** anclada a lo que vio: *"Es muy general. Menciona brevemente qué librería o concepto estuviste probando en tu código y en la terminal durante la sesión."*
- **Caso C — Explicación honesta y básica (*Desbloqueo inmediato*):**
  - El prompt calibra explícitamente que **no es un examen universitario**: se aceptan explicaciones informales, con faltas de ortografía, dudas no resueltas (*"intenté arreglar un bug con asyncio.gather pero me siguió dando error de event loop y leí la documentación"*) o tareas intermedias ocurridas entre dos capturas de 5 minutos, siempre que sean coherentes con la evidencia general de la sesión.

#### 4.3 Límite Duro Anti-Rigidez (`max_ai_attempts = 3`)
Para garantizar que un capricho del LLM **jamás te deje secuestrado**:
- **Intento 1:** Evaluación estándar (`APPROVE` o `ASK_FOLLOWUP` con 1 pregunta clara).
- **Intento 2:** Evalúa en conjunto tu explicación inicial + tu aclaración con criterio flexible.
- **Intento 3:** Umbral relajado de buena fe. Si aun tras un 3er intento real (>150 caracteres coherentes) la IA no aprueba, se habilita en la misma ventana un botón de **"Desbloqueo por Reflexión Forzada"** tras un *cooldown* de 120 segundos (quedando registrado en estadísticas como `UNLOCKED_MAX_ATTEMPTS`).

---

### 5. Control Complementario del Navegador (`/etc/hosts`)

#### Evaluación Técnica: ¿Vale la pena mantenerlo junto al Supervisor IA?
**Sí, como capa opcional por perfil (`blocked_domains`), porque ambos mecanismos resuelven problemas distintos y se complementan:**
- **El Supervisor IA (cada ~5 min)** es perfecto para **sitios de doble uso** (`youtube.com`, `reddit.com`, `google.com`, `github.com`), donde bloquear el dominio entero te impediría ver un tutorial legítimo de Python o leer un hilo técnico.
- **`/etc/hosts` (instantáneo, 0 ms)** es perfecto para **sitios 100% distractores** (`tiktok.com`, `x.com`, `instagram.com`, `twitch.tv`). Corta en seco el acto reflejo de memoria muscular (`Ctrl+T` $\rightarrow$ `x.com`) antes de que caigas en la tentación y pierdas un *Strike*.

#### Dos Detalles Críticos para tu Setup en Garuda Linux
1. **Neutralización temporal de DNS-over-HTTPS (DoH) en Firefox/Zen/FireDragon/LibreWolf:**
   - Tus navegadores basados en Gecko suelen traer DoH activo, lo cual ignora `/etc/hosts`.
   - Solución limpia y oficial de Mozilla: incluir dentro del bloque temporal de `/etc/hosts` las líneas `0.0.0.0 use-application-dns.net` y `:: use-application-dns.net`, seguido de `resolvectl flush-caches`. Al detectar ese dominio canario bloqueado, Firefox, Zen, FireDragon y LibreWolf desactivan DoH automáticamente y respetan `/etc/hosts` mientras dura la sesión; al restaurar `/etc/hosts`, recuperan su comportamiento habitual.
2. **Restauración Atómica Garantizada (incluso tras apagón o *kernel panic*):**
   - Nunca se trunca `/etc/hosts` directamente: `focuslock-guard` lee `/etc/hosts`, inserta o elimina únicamente la sección delimitada por `# >>> FOCUSLOCK-START >>>` y `# <<< FOCUSLOCK-END <<<`, escribe en `/etc/hosts.focuslock.tmp`, hace `fsync()` y ejecuta `os.replace()` (renombrado atómico POSIX).
   - Al arrancar Linux (`WantedBy=multi-user.target`), `focuslock-guard` verifica `/var/lib/focuslock/session.json`: si no hay sesión activa, **limpia cualquier bloque residual en `/etc/hosts` automáticamente durante el boot**.

---

### 6. Sistema Antitrampas vs. Seguridad (Anti-Brick)

#### 6.1 Persistencia ante Reinicios, Apagones y Intentos de Matar el Proceso
- **Tiempo efectivo (`active_time`) vs. Reloj de pared:** Si inicias una sesión de 60 minutos, trabajas 15 minutos y apagas el PC durante 2 horas, **no puedes trampear el reloj esperando con el PC apagado**: `focuslockd` guarda `remaining_work_seconds` (actualizado cada 10 s y en `SIGTERM`). Al volver a encender e iniciar sesión en Plasma o Hyprland, `focuslockd` arranca automáticamente con los **45 minutos restantes** intactos.
- **Protección contra `kill` y edición de estado:**
  - En modo usuario (Fases 1–3): `systemd --user` revive `focuslockd` en 1 segundo si le mandas `kill -9`, y `session.json` lleva firma de integridad HMAC.
  - En modo endurecido (Fase 4 con `focuslock-guard` como `root`): `/var/lib/focuslock/session.json` pertenece a `root:root` (`0644`), por lo que tu usuario normal no puede borrarlo ni editar `remaining_seconds`, y si ejecutas `systemctl --user stop focuslockd`, `focuslock-guard` lo reactiva en `<3 segundos`.
- **Límite deliberado de seguridad:** **Jamás bloqueamos `sudo`, `pkexec`, ni el cambio a TTY (`Ctrl+Alt+F3`).** El objetivo de un bloqueador de productividad sano es añadir fricción suficiente para derrotar la procrastinación impulsiva, nunca instalar un *rootkit* contra el propio dueño de la máquina que pueda dejarte sin acceso administrativo ante un fallo de Wayland.

#### 6.2 Mecanismo de Emergencia (*Escape Hatch* con Validación IA + Respaldo 30s)
Disponible en cualquier momento desde el botón discreto *"Emergencia"* de la UI o ejecutando `focuslock emergency-unlock` en cualquier terminal o TTY (`Ctrl+Alt+F3`), sin retos tediosos de caracteres aleatorios ni esperas fijas innecesarias:
1. **Explicación breve del motivo de emergencia:** Muestra un campo corto para describir por qué necesitas abortar la sesión.
2. **Evaluación rápida por IA (timeout estricto $\le 8\text{ s}$):**
   - Si la IA responde dentro de los **8 segundos** confirmando que es una razón válida, real y coherente (ej. llamada urgente, imprevisto familiar/laboral, necesidad de salir, bloqueo técnico real), **desbloquea de inmediato**.
   - Rechaza excusas vagas de procrastinación (*"ya me aburrí"*, *"no tengo ganas"*, *"quiero ver algo"*) o texto sin sentido (*"asdf"*), pidiendo un motivo real.
3. **Respaldo Anti-Brick Garantizado (sin red, sin IA aún activa en Fase 1, o si la API tarda $> 8\text{ s}$):**
   - Si no hay conexión, falta API key o la petición supera los `8 segundos`, se activa automáticamente una **espera corta de `30 segundos` seguida de una confirmación simple** (`Confirmar desbloqueo [s/N]`).
4. Al completarlo: registra la sesión como `ABORTED_EMERGENCY` junto con el motivo escrito (rompiendo la racha de sesiones completadas) y **restaura todo de inmediato** (descarga script KWin / devuelve ventanas de Hyprland, limpia `/etc/hosts`, borra `/dev/shm` y pasa a `IDLE`).

#### 6.3 Fallo de Red, Sin Cuota (`429`) o Caída de la API
- **Durante la sesión activa (falla un chequeo de captura):**
  - El bloque `finally` **borra inmediatamente las imágenes de `/dev/shm`**.
  - Reintenta 1 vez a los 10 segundos; si sigue fallando (sin Wi-Fi, timeout, error `429` o `5xx`), **no congela ni penaliza tu reloj**. Registra en el log local `SKIPPED_OFFLINE` junto con qué aplicación permitida estaba enfocada según KWin/Hyprland (para mantener trazabilidad mínima local) y continúa con el bloqueo de apps hasta el siguiente intervalo.
- **Justo en la Puerta de Salida (`00:00`, sin internet o sin cuota de API):**
  - Tras 1 reintento fallido (timeout máximo de 12 s), la ventana `focuslock-ui` (y `focuslock unlock`) conmuta automáticamente a **Modo Validación Offline**:
    1. Exige escribir una explicación real de **mínimo 250 caracteres y al menos 25 palabras distintas** (filtro local anti-relleno que rechaza repeticiones tipo `"asdf asdf"` o `"aaaa..."`).
    2. Activa un **temporizador de reflexión de 60 segundos** antes de habilitar el botón *"Desbloquear (Modo Offline)"*.
    3. Guarda tu explicación marcada como `UNLOCKED_OFFLINE_FALLBACK` en el historial. **Nunca te quedas atrapado por culpa del router o de la API.**

---

### 7. Experiencia de Usuario (UX), CLI y Casos Límite

#### 7.1 Comandos Exactos de la CLI (`focuslock`)
```bash
# Iniciar una sesión (con flags o asistente interactivo; --dev-timeout desbloquea automáticamente para pruebas seguras)
focuslock start python -d 60m -t "Implementar cliente async con httpx y tests en pytest"
focuslock start python -d 10m -t "Prueba segura" --dev-timeout 45s

# Ver estado en vivo (tiempo restante, tarea, strikes, chequeos realizados)
focuslock status
focuslock status --json              # Ideal para widgets de Plasma o Waybar en Hyprland

# Gestión de perfiles y detector de IDs de ventanas Wayland
focuslock profiles list
focuslock profiles show python
focuslock detect-window              # Enfoca cualquier ventana en 3s y muestra su resourceClass/desktopFileName

# Abrir o completar la Puerta de Salida (GUI o modo texto --cli)
focuslock unlock
focuslock unlock --cli

# Salida de emergencia (motivo breve validado por IA en <=8s; respaldo offline de 30s + confirmación simple)
focuslock emergency-unlock

# Configurar API Key en KDE Wallet y probar captura silenciosa + conexión IA sin bloquear
focuslock auth set-key
focuslock doctor                     # Diagnóstico completo de KWin/Hyprland, spectacle/grim, /dev/shm y Gemini

# Historial, rachas y auditoría de resúmenes de texto de sesiones pasadas
focuslock history
focuslock logs --last
```

#### 7.2 Notificaciones al Usuario (`notify-send`)
- **Al iniciar:** *"🔒 Sesión iniciada (python — 60m): Implementar cliente async... Apps permitidas activas."*
- **Al intentar abrir app prohibida (con *debounce* de 5 s):** *"🚫 Discord bloqueado durante la sesión. Restan 43m 12s."*
- **Durante chequeos `ON_TASK`:** **Ninguna** (silencio total para no interrumpir tu *flow* ni revelar el temporizador aleatorio).
- **Si detecta `OFF_TASK`:** *"⚠️ Distracción detectada (Strike 1): [motivo]. Reloj PAUSADO."* $\rightarrow$ y al retomar: *"✅ Actividad retomada. Reloj en marcha."*
- **Aviso previo de cierre:** A falta de `5 minutos`, notificación suave: *"⏳ Quedan 5 minutos. Ve preparando el cierre para explicar tu avance."*

#### 7.3 Resolución de Casos Límite en tu Sistema
1. **Doble Monitor (`HDMI-A-1` + `eDP-1`):**
   - Por defecto se capturan **ambos monitores a la vez** (`spectacle -f -b -n` en KDE / `grim` sin `-o` en Hyprland $\rightarrow$ `3840x1232`) y Pillow lo reescala en memoria a `2304x739` WebP antes de enviarlo. Así la IA ve si tienes VS Code en un monitor pero un stream o juego abierto en el otro, manteniendo texto legible y bajo costo. (Configurable a `capture_monitors = "active"` si algún día compartes el segundo monitor).
2. **Diálogos del sistema, selectores de archivos y Polkit:**
   - Cubiertos por la Lista Blanca Inmutable de Sistema (`xdg-desktop-portal-kde`, `polkit-kde-authentication-agent-1`, `kwalletd6`, `plasmashell`) + herencia automática `transientFor` para subventanas de cualquier app permitida.
3. **Suspensión del PC o Bloqueo de Pantalla (`Meta+L` para ir al baño):**
   - `focuslockd` escucha en D-Bus `org.freedesktop.login1.Manager.PrepareForSleep` y `org.freedesktop.ScreenSaver.ActiveChanged` (`LockedHint`).
   - Si suspendes la laptop o bloqueas la pantalla: (a) **pausa el reloj** (para que nadie deje la pantalla bloqueada 60 min corriendo el tiempo) y (b) **suspende las capturas** (para no fotografiar la pantalla de bloqueo ni generar falsos `OFF_TASK`). Al desbloquear, reanuda el reloj y recalcula el próximo *jitter*.
4. **Cambio de Entorno Gráfico a mitad de sesión (KDE Plasma 6 $\leftrightarrow$ Hyprland):**
   - Si cierras sesión en Plasma con 32 minutos pendientes y entras en Hyprland, `focuslockd.service` (`WantedBy=graphical-session.target`) arranca automáticamente en Hyprland, detecta `HYPRLAND_INSTANCE_SIGNATURE`, activa `HyprlandAdapter` + `grim`, carga los 32 minutos pendientes de `session.json` y continúa exactamente la misma sesión sin perder el historial de capturas.

---

### 8. Roadmap de Implementación por Fases

Para construir y probar sin riesgo de bloquearte durante el desarrollo, dividiremos la implementación en **4 fases incrementales** (con un flag `--dev-timeout 2m` en pruebas iniciales):

#### Fase 1: MVP — Motor de Sesión y Bloqueo de Ventanas (100% Local, Sin IA)
- Esqueleto Python (`pyproject.toml`), carga de `config.toml` y comando `focuslock detect-window` + `focuslock doctor`.
- Demonio `focuslockd` con socket Unix, máquina de estados persistente, pausa en suspensión/bloqueo de pantalla y CLI (`start`, `status`, `emergency-unlock`).
- Adaptadores `KWin6Adapter` (script JS dinámico + D-Bus) y `HyprlandAdapter` (sockets IPC), probando minimizado/cuarentena y diálogos del sistema.

#### Fase 2: Capturas Silenciosas en RAM + Supervisor IA con Jitter
- Módulo `EphemeralCaptureBatch` en `/dev/shm` (`spectacle -f -b -n` / `grim` + compresión Pillow WebP + borrado garantizado `finally`).
- Almacenamiento de API Key en KDE Wallet (`focuslock auth set-key`).
- Planificador aleatorio (3–7 min) con mini-ráfagas de 3 capturas (`t=0s, +4s, +8s`), cliente `gemini-2.5-flash` con JSON estructurado, motor de *Strikes* (congelación de reloj + `+5 min` en reincidencia) y log de texto `.jsonl`.

#### Fase 3: Puerta de Salida (`Exit Gate`) con Validación Cruzada
- Estado `LOCKED_PENDING_EXPLANATION` al llegar a `00:00` (con bloqueo de todas las apps salvo la UI de salida).
- Ventana nativa `focuslock-ui` en **PyQt6** (más fallback CLI `focuslock unlock --cli`), cruce de tu explicación contra el log `.jsonl` de la sesión, flujo de repregunta (máx. 3 intentos) y fallback automático offline.

#### Fase 4: Endurecimiento Antitrampas (`focuslock-guard`), `/etc/hosts` y Pulido
- Unidad `systemd --user` (`focuslockd.service`) + micro-servicio opcional `focuslock-guard.service` (`root`) para proteger `/var/lib/focuslock/session.json` y vigilar que `focuslockd` no sea detenido.
- Bloqueo opcional de dominios en `/etc/hosts` con dominio canario DoH (`use-application-dns.net`) y limpieza automática en el arranque.
- Comandos `focuslock history` / `focuslock logs` y salida `--json` para barra de estado en KDE/Hyprland.

---

## Decisiones Clave Confirmadas por el Usuario

1. **Stack y Proveedor de IA:** **Aprobado** — Python 3.14 + `PyQt6` y **Gemini 2.5 Flash** con la API key en **KDE Wallet**.
2. **Formato de Supervisión Visual:** **Aprobado** — Mini-ráfaga silenciosa de **3 capturas (`t=0s, +4s, +8s`) de ambos monitores** en `/dev/shm`.
3. **Severidad de Penalizaciones (`OFF_TASK`):** **Aprobado** — Esquema gradual (**Strike 1:** congela el reloj; **Strike 2+:** congela reloj + suma `+5 min` + minimiza ventana distractora).
4. **Bloqueo `/etc/hosts` Complementario:** **Aprobado** — Incluir `focuslock-guard` (`root`) y `/etc/hosts` + neutralización DoH en Fase 4.
5. **Comportamiento al Bloquear Pantalla / Apagar PC:** **Aprobado** — Modo **`active_time`** por defecto.
6. **Escape Hatch de Emergencia (Ajustado y Aprobado):** Sin reto de 64 caracteres ni espera fija de 60 segundos. Se pide escribir brevemente el motivo de emergencia a la IA; si es una razón válida y coherente (rechazando excusas vagas como *"ya me aburrí"* o texto aleatorio), desbloquea de inmediato. Si no hay conexión o la API tarda **más de 8 segundos**, activa automáticamente una **espera corta de 30 segundos + confirmación simple**.
