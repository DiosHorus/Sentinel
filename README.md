<div align="center">

# 🛡️ Sentinel

**Bloqueador temporal de productividad para Linux (Wayland) con lista blanca de aplicaciones, supervisión visual aleatoria en RAM e Inteligencia Artificial, y puerta de salida validada por evidencia.**

[![Python](https://img.shields.io/badge/Python-3.12%2B%20(tested%203.14)-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Wayland](https://img.shields.io/badge/Wayland-KDE%20Plasma%206%20%7C%20Hyprland-blueviolet)](https://wayland.freedesktop.org/)
[![UI](https://img.shields.io/badge/UI-PyQt6-41CD52?logo=qt&logoColor=white)](https://riverbankcomputing.com/software/pyqt/)
[![AI](https://img.shields.io/badge/Vision%20AI-Gemini%202.5%20Flash-4285F4?logo=googlegemini&logoColor=white)](https://ai.google.dev/)
[![Tests](https://img.shields.io/badge/pytest-154%20passed-success)](tests/)

</div>

---

## 🎯 ¿Cuál es el objetivo de Sentinel?

La mayoría de bloqueadores de productividad fallan por dos extremos: o son fáciles de burlar en un momento de impulso, o usan métodos agresivos (`kill -9`) que destruyen trabajo sin guardar y pueden dejarte fuera de tu propio sistema.

**Sentinel** busca añadir **fricción cognitiva real y justa** para proteger tus bloques de estudio o programación en Linux Wayland, sin perder datos ni comprometer la privacidad o seguridad del equipo:

- **Cero pérdida de datos:** en lugar de matar procesos, minimiza (KWin 6) o aísla en un *scratchpad* invisible (Hyprland) cualquier app fuera de la lista blanca.
- **Anti-trampas sin `kill` ni bloqueo de TTY/sudo:** usa tiempo activo real (`active_time`, pausado en suspensión o bloqueo de pantalla) y estado firmado con HMAC.
- **Supervisión contextual inteligente (no solo bloqueo ciego):** permite usar navegadores para documentación o tutoriales técnicos, pero detecta distracciones sostenidas con mini-ráfagas efímeras en RAM.
- **Anti-Brick garantizado:** si falla internet, se agota la cuota (`429`) o la IA es demasiado estricta, siempre existe un respaldo local validado para nunca secuestrar tu equipo.

---

## ⚙️ ¿Cómo funciona?

### 1. Arquitectura general

Sentinel separa completamente el núcleo de sesión gráfica del guardián privilegiado mínimo para respetar el modelo de seguridad de Wayland:

```mermaid
flowchart TB
    subgraph UserSession["Sesión Gráfica Wayland (UID usuario)"]
        CLI["CLI: sentinel"]
        UI["Exit Gate UI: sentinel-ui (PyQt6)"]
        Daemon["Demonio: sentineld (asyncio)"]
        Comp["KWin 6 Script JS / Hyprland IPC"]
        Cap["Capturador RAM: spectacle / grim -> /dev/shm"]
        Wallet["KDE Wallet / secrets.env (0600)"]
    end

    subgraph Guard["Privilegios Mínimos (root, PrivateNetwork=yes)"]
        SG["sentinel-guard (sin red ni IA)"]
        Hosts["/etc/hosts + DoH canario"]
        State["/var/lib/sentinel/session.json (0644)"]
    end

    Cloud["API Visión / Texto (Gemini 2.5 Flash)"]

    CLI <-->|"Unix Socket NDJSON\n$XDG_RUNTIME_DIR/sentinel.sock"| Daemon
    UI <-->|"Unix Socket NDJSON"| Daemon
    Comp <-->|"D-Bus (KWin 6) o\nUnix Socket2 (Hyprland)"| Daemon
    Daemon --> Cap
    Daemon --> Wallet
    Daemon <-->|"HTTPS TLS (Structured Outputs)"| Cloud
    Daemon <-->|"Unix Socket SO_PEERCRED\n/run/sentinel/guard.sock"| SG
    SG --> Hosts
    SG --> State
    SG -.->|"Watchdog <3s"| Daemon
```

### 2. Ciclo de vida de una sesión

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> ACTIVE: sentinel start
    ACTIVE --> PAUSED_OFF_TASK: IA detecta OFF_TASK (congela reloj)
    PAUSED_OFF_TASK --> ACTIVE: Re-chequeo confirma ON_TASK
    ACTIVE --> PAUSED_SYSTEM: Suspensión PC o Pantalla Bloqueada
    PAUSED_SYSTEM --> ACTIVE: Despertar / Desbloqueo de pantalla
    ACTIVE --> LOCKED_PENDING_EXPLANATION: Reloj llega a 00:00
    LOCKED_PENDING_EXPLANATION --> LOCKED_PENDING_EXPLANATION: IA pide aclaración (intento 1..3)
    LOCKED_PENDING_EXPLANATION --> IDLE: IA aprueba / Reflexión Forzada / Fallback Offline
    ACTIVE --> IDLE: Escape Hatch completado (ABORTED_EMERGENCY)
    LOCKED_PENDING_EXPLANATION --> IDLE: Escape Hatch completado (ABORTED_EMERGENCY)
```

### 3. Pilares técnicos

- **Control de ventanas orientado a eventos (0% polling):**
  - **KDE Plasma 6 (`KWin6Adapter`):** inyecta dinámicamente un script JS con la API oficial de KWin 6 (`workspace.windowList()`, `workspace.windowActivated`, `workspace.windowAdded`, `callDBus`), protegiendo componentes críticos del sistema (`plasmashell`, `polkit`, `kwalletd6`, `spectacle`, portales XDG, etc.) y heredando permisos para diálogos hijos (`transientFor`).
  - **Hyprland (`HyprlandAdapter`):** escucha en vivo `.socket2.sock` y despacha sobre `.socket.sock`, moviendo ventanas prohibidas a `special:sentinel_quarantine` y restaurándolas al terminar.
  - Si insistes 3 veces en menos de 20 segundos en abrir una app bloqueada, aplica un cierre limpio (`closeWindow()`), jamás `SIGKILL`.
- **Capturas silenciosas 100% en RAM (`/dev/shm`):**
  - En intervalos impredecibles con *jitter* aleatorio (`3–7 min`), toma una **mini-ráfaga de 3 capturas** (`t=0s, +4s, +8s`) usando `spectacle -f -b -n` (KDE) o `grim` (Hyprland) para capturar ambos monitores a la vez.
  - Reescala y comprime a WebP en memoria con `Pillow` (`3840x1232` → `2304x739`) dentro de `/dev/shm/sentinel_<uid>` (`0700`) y borra determinísticamente cada archivo en un bloque `finally` sin tocar el SSD.
- **Penalizaciones graduales (`OFF_TASK`):**
  - `UNCERTAIN` (`confidence < 0.75` o transición breve en 1 solo frame): sin castigo, re-chequeo silencioso en `45–75s`.
  - **Strike 1:** congela el reloj (`PAUSED_OFF_TASK`) hasta confirmar vuelta al trabajo (`60–90s`).
  - **Strike 2+:** congela el reloj + suma `+5 minutos` + minimiza la ventana distractora.
  - Si se cae internet o aparece HTTP `429`: reintenta 1 vez y registra `SKIPPED_OFFLINE` sin congelar ni penalizar el reloj.
- **Puerta de Salida (`00:00`) y *Escape Hatch*:**
  - Al llegar a `00:00`, bloquea todas las apps salvo `sentinel-ui` (`PyQt6`, `WindowStaysOnTopHint`) o el respaldo `sentinel unlock --cli`.
  - Cruza tu explicación contra el log textual `.jsonl` de la sesión sin revelar pistas literales si detecta contradicción.
  - **Anti-rigidez:** tras 3 intentos sustantivos (`>150` chars coherentes), habilita **Desbloqueo por Reflexión Forzada** tras 120s. Si falla la red/API, conmuta a **Modo Validación Offline** (mínimo 250 caracteres, 25 palabras únicas, filtro anti-relleno y 60s de espera).
  - **Emergencia (`D-16`):** `sentinel emergency-unlock` o botón *Emergencia* en la UI evalúa el motivo con IA en `<= 8s` (o activa respaldo local de `30s` + confirmación simple).
- **Guardián mínimo (`sentinel-guard`) y bloqueo de dominios (`D-02`, `D-14`, `D-15`):**
  - Proceso `root` aislado (`PrivateNetwork=yes`, sin red, sin IA y sin GUI) que autentica llamadas por kernel **`SO_PEERCRED`** (`UID == 1000`), custodia `/var/lib/sentinel/session.json` (`0644`) y reactiva `sentineld.service` en `<3s` si se detiene durante una sesión activa.
  - Gestiona de forma atómica (`tmp` + `fsync` + `os.replace`) el bloque `# >>> SENTINEL-START >>>` / `# <<< SENTINEL-END <<<` en `/etc/hosts` junto al dominio canario DoH (`0.0.0.0 use-application-dns.net` y `:: use-application-dns.net`), refrescando caché con `resolvectl flush-caches` y limpiando bloques residuales al arranque si no hay sesión activa.
  - **Regla D-15:** nunca modifica `sudo`, `pkexec` ni el cambio a TTY (`Ctrl+Alt+F3`).

---

## 📊 Estado del Proyecto

### ✅ Todas las fases completadas (1 a 4)

- **Fase 1 — MVP local (Completada y validada):**
  - Configuración TOML (`config/config.example.toml`) con perfiles reales (`python`, `estudio`), modelos de sesión con firma `HMAC-SHA256` (`models.py`, `config.py`).
  - Adaptadores nativos para **KWin 6** y **Hyprland** (`src/sentinel/compositors/`).
  - Demonio `asyncio` (`sentineld`) con socket Unix NDJSON, máquina de estados persistente, `--dev-timeout` y monitor D-Bus de suspensión/bloqueo de pantalla (`power_monitor.py`).
  - CLI `sentinel` con `start`, `status [--json]`, `profiles list/show`, `detect-window`, `doctor` y `emergency-unlock`.
- **Fase 2 — Capturas en RAM + Supervisor IA con Jitter (Completada y validada):**
  - `EphemeralCaptureBatch` en `/dev/shm` (`0700`) y backends `spectacle` / `grim` + compresión WebP en memoria (`src/sentinel/capture/`).
  - Gestión segura de API key en KDE Wallet (`keyring`) con respaldo `secrets.env` (`0600`), prompts blindados con filtro de privacidad y cliente `GeminiSupervisor` (`gemini-2.5-flash` con Structured Outputs) (`src/sentinel/ai/`).
  - Planificador con *jitter* aleatorio (`scheduler.py`), motor de *Strikes* graduales, logs `.jsonl` sin imágenes y comandos `sentinel auth` (`set-key`, `status`, `clear`) y `sentinel logs`.
- **Fase 3 — Puerta de Salida / Exit Gate (Completada y validada):**
  - Ventana modal nativa en **PyQt6** (`sentinel-ui` en `src/sentinel/ui/exit_gate.py`) con resumen, historial, modo Reflexión Forzada (120s), Modo Offline (250 chars + 25 palabras únicas + filtro anti-relleno + 60s) y diálogo de Emergencia `D-16`.
  - Evaluación cruzada IA contra el log `.jsonl` sin revelar pistas literales, estado `LOCKED_PENDING_EXPLANATION` al llegar a `00:00` y comando `sentinel unlock [--cli]` funcional en entornos con o sin GUI.
  - Protección de herramientas nativas de captura/configuración en `SYSTEM_IMMUTABLE_APPS` (`spectacle`, `systemsettings`, `slurp`, `swappy`).
- **Fase 4 — Endurecimiento Antitrampas y `systemd` (Completada y verificada):**
  - Guardián mínimo `sentinel-guard` (`src/sentinel/guard/`) sin red ni IA, verificación `SO_PEERCRED`, custodia de `/var/lib/sentinel/session.json` (`0644`), watchdog `<3s` y bloqueo atómico en `/etc/hosts` + dominio canario DoH `use-application-dns.net` + `resolvectl flush-caches`.
  - Unidades `systemd/sentineld.service` (`systemd --user`, `WantedBy=graphical-session.target`) y `systemd/sentinel-guard.service` (`PrivateNetwork=yes`, `WantedBy=multi-user.target`) + script `scripts/install_services.sh`.
  - Comando `sentinel history` (sesiones pasadas, tiempo enfocado y rachas) y campos listos para barras de estado (Waybar / KDE Plasma) en `sentinel status --json` (`text`, `tooltip`, `alt`, `class`, `percentage`, `guard_active`).
  - **154 pruebas pasando** con `pytest` (`tests/`).

---

## 📁 Estructura del Repositorio

```text
Sentinel/
├── pyproject.toml
├── PLAN.md                         # Diseño técnico detallado por fases
├── DECISIONES.md                   # Registro de decisiones de arquitectura (D-01 a D-16)
├── config/
│   └── config.example.toml         # Plantilla de configuración y perfiles
├── systemd/
│   ├── sentineld.service           # Unidad systemd --user (sesión gráfica)
│   └── sentinel-guard.service      # Unidad systemd de sistema (PrivateNetwork=yes)
├── scripts/
│   └── install_services.sh         # Instalador/desinstalador limpio (con --dry-run)
├── src/sentinel/
│   ├── cli.py                      # CLI principal (`sentinel`)
│   ├── config.py                   # Carga/validación TOML y rutas XDG
│   ├── models.py                   # Estados, IPC NDJSON, HMAC, status bar y validadores
│   ├── ai/                         # Secretos KDE Wallet, prompts y cliente Gemini
│   ├── capture/                    # Lotes efímeros en /dev/shm y backends spectacle/grim
│   ├── compositors/                # Adaptadores KWin 6 (JS + D-Bus) e Hyprland (IPC)
│   ├── daemon/                     # Demonio asyncio, state machine, power monitor y scheduler
│   ├── guard/                      # Guardián root mínimo (hosts.py, daemon.py, client.py)
│   └── ui/                         # Puerta de Salida modal en PyQt6 (`sentinel-ui`)
└── tests/                          # Suite de pruebas unitarias e integración (154 tests)
```

---

## 🚀 Instalación y Uso Local (Desarrollo)

### Requisitos del sistema
- Linux con **Wayland** (**KDE Plasma 6 / KWin 6** o **Hyprland**)
- **Python 3.12+** (probado en Python `3.14.10`)
- `spectacle` (KDE) o `grim` (Hyprland) para capturas silenciosas en Fase 2+
- Opcional: `notify-send` para notificaciones y `kwallet` / Secret Service para almacenar la API key

### Puesta en marcha

```bash
git clone https://github.com/DiosHorus/Sentinel.git
cd Sentinel

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,phase3]"
```

### Comandos principales

```bash
# 1. Verificar compatibilidad del sistema (Wayland, KWin/Hyprland, /dev/shm, Pillow, PyQt6)
sentinel doctor

# 2. Guardar API Key de Gemini en KDE Wallet (o respaldo 0600 en secrets.env)
sentinel auth set-key
sentinel auth status

# 3. Explorar perfiles y detectar el ID real de cualquier ventana Wayland
sentinel profiles list
sentinel profiles show python
sentinel detect-window

# 4. Iniciar una sesión de prueba segura (autodesbloqueo garantizado con --dev-timeout)
sentinel start python -d 15m -t "Practicar asyncio y pruebas en pytest" --dev-timeout 2m
sentinel status
sentinel status --json

# 5. Revisar historial de supervisión, estadísticas de sesiones/rachas y desbloquear al finalizar
sentinel logs --last
sentinel history
sentinel unlock           # Abre interfaz PyQt6 (o cae a --cli si no hay GUI)
sentinel unlock --cli     # Flujo completo desde terminal / TTY

# 6. Escape Hatch de emergencia (validación IA <=8s o respaldo local de 30s)
sentinel emergency-unlock
```

### Servicios `systemd` (opcional tras revisar unidades)

Antes de activar los servicios puedes inspeccionar exactamente qué hace cada acción con `--dry-run`:

```bash
# Servicio de usuario (sin root)
./scripts/install_services.sh install-user --dry-run
./scripts/install_services.sh install-user

# Guardián root mínimo (tras revisar systemd/sentinel-guard.service)
./scripts/install_services.sh install-guard --uid "$(id -u)" --dry-run
```

### Ejecutar tests

```bash
QT_QPA_PLATFORM=offscreen pytest -v
```

---

## 📄 Documentación Adicional

- [PLAN.md](PLAN.md) — Especificación técnica completa y hoja de ruta por fases.
- [DECISIONES.md](DECISIONES.md) — Registro de decisiones arquitectónicas (`D-01` a `D-16`) y alternativas descartadas.
