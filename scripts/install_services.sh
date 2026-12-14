#!/usr/bin/env bash
set -euo pipefail

# Script de instalación / desinstalación de unidades systemd para Sentinel.
# Respeta D-15: nunca modifica sudo, pkexec ni la configuración de TTY.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SYSTEMD_SRC_DIR="${REPO_ROOT}/systemd"

USER_UNIT_NAME="sentineld.service"
GUARD_UNIT_NAME="sentinel-guard.service"
USER_SYSTEMD_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
SYSTEM_SYSTEMD_DIR="/etc/systemd/system"

TARGET_UID="${SUDO_UID:-${SENTINEL_GUARD_UID:-$(id -u)}}"
DRY_RUN=0
ENABLE_NOW=1

usage() {
    cat <<'EOF'
Uso: install_services.sh <acción> [opciones]

Acciones:
  install-user      Instala y habilita sentineld.service (systemd --user, sin root).
  install-guard     Instala y habilita sentinel-guard.service (requiere ejecutarse como root).
  uninstall-user    Detiene, deshabilita y elimina sentineld.service (systemd --user).
  uninstall-guard   Detiene, deshabilita y elimina sentinel-guard.service y limpia /etc/hosts.
  status            Muestra el estado de ambos servicios (sin privilegios).

Opciones:
  --uid <UID>       UID del usuario protegido por sentinel-guard (por defecto: SUDO_UID o id -u).
  --no-start        Habilita la unidad sin arrancarla de inmediato.
  --dry-run         Muestra las acciones sin modificar archivos ni unidades systemd.
  -h, --help        Muestra esta ayuda.
EOF
}

log_info() {
    printf '[sentinel-systemd] %s\n' "$*"
}

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] %s\n' "$*"
    else
        "$@"
    fi
}

resolve_binary() {
    local name="$1"
    if [[ -x "${REPO_ROOT}/.venv/bin/${name}" ]]; then
        printf '%s\n' "${REPO_ROOT}/.venv/bin/${name}"
        return 0
    fi
    if command -v "${name}" >/dev/null 2>&1; then
        command -v "${name}"
        return 0
    fi
    return 1
}

render_user_unit() {
    local bin_path="$1"
    local src="${SYSTEMD_SRC_DIR}/${USER_UNIT_NAME}"
    sed "s|^ExecStart=.*|ExecStart=${bin_path}|" "${src}"
}

render_guard_unit() {
    local bin_path="$1"
    local target_uid="$2"
    local src="${SYSTEMD_SRC_DIR}/${GUARD_UNIT_NAME}"
    sed "s|^ExecStart=.*|ExecStart=${bin_path} --uid ${target_uid}|" "${src}"
}

do_install_user() {
    local bin_path
    if ! bin_path="$(resolve_binary "sentineld")"; then
        echo "Error: no se encontró el binario 'sentineld' ni en .venv/bin ni en PATH." >&2
        exit 1
    fi

    log_info "Instalando ${USER_UNIT_NAME} -> ${USER_SYSTEMD_DIR}/${USER_UNIT_NAME} (ExecStart=${bin_path})"
    run_cmd mkdir -p "${USER_SYSTEMD_DIR}"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "--- ${USER_SYSTEMD_DIR}/${USER_UNIT_NAME} ---"
        render_user_unit "${bin_path}"
        echo "------------------------------------------"
    else
        render_user_unit "${bin_path}" > "${USER_SYSTEMD_DIR}/${USER_UNIT_NAME}"
        chmod 0644 "${USER_SYSTEMD_DIR}/${USER_UNIT_NAME}"
    fi

    run_cmd systemctl --user daemon-reload
    if [[ "${ENABLE_NOW}" -eq 1 ]]; then
        run_cmd systemctl --user enable --now "${USER_UNIT_NAME}"
    else
        run_cmd systemctl --user enable "${USER_UNIT_NAME}"
    fi
}

do_uninstall_user() {
    log_info "Desinstalando ${USER_UNIT_NAME}..."
    run_cmd systemctl --user disable --now "${USER_UNIT_NAME}" >/dev/null 2>&1 || true
    run_cmd rm -f "${USER_SYSTEMD_DIR}/${USER_UNIT_NAME}"
    run_cmd systemctl --user daemon-reload
}

do_install_guard() {
    if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
        echo "Error: 'install-guard' requiere ejecutarse en una shell con privilegios root." >&2
        exit 1
    fi
    if [[ ! "${TARGET_UID}" =~ ^[0-9]+$ || "${TARGET_UID}" -eq 0 ]]; then
        echo "Error: pasa un '--uid <UID>' no-root válido (ej. --uid 1000)." >&2
        exit 1
    fi

    local bin_path
    if ! bin_path="$(resolve_binary "sentinel-guard")"; then
        echo "Error: no se encontró el binario 'sentinel-guard' ni en .venv/bin ni en PATH." >&2
        exit 1
    fi

    local guard_target="/usr/local/bin/sentinel-guard"
    log_info "Instalando ${GUARD_UNIT_NAME} (UID=${TARGET_UID}, binario=${bin_path})"

    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] ln -sfn ${bin_path} ${guard_target}"
        echo "--- ${SYSTEM_SYSTEMD_DIR}/${GUARD_UNIT_NAME} ---"
        render_guard_unit "${guard_target}" "${TARGET_UID}"
        echo "---------------------------------------------"
    else
        install -d -m 0755 /usr/local/bin "${SYSTEM_SYSTEMD_DIR}" /var/lib/sentinel
        ln -sfn "${bin_path}" "${guard_target}"
        render_guard_unit "${guard_target}" "${TARGET_UID}" > "${SYSTEM_SYSTEMD_DIR}/${GUARD_UNIT_NAME}"
        chmod 0644 "${SYSTEM_SYSTEMD_DIR}/${GUARD_UNIT_NAME}"
    fi

    run_cmd systemctl daemon-reload
    if [[ "${ENABLE_NOW}" -eq 1 ]]; then
        run_cmd systemctl enable --now "${GUARD_UNIT_NAME}"
    else
        run_cmd systemctl enable "${GUARD_UNIT_NAME}"
    fi
}

do_uninstall_guard() {
    if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
        echo "Error: 'uninstall-guard' requiere ejecutarse en una shell con privilegios root." >&2
        exit 1
    fi

    log_info "Deteniendo y eliminando ${GUARD_UNIT_NAME}..."
    run_cmd systemctl disable --now "${GUARD_UNIT_NAME}" >/dev/null 2>&1 || true
    run_cmd rm -f "${SYSTEM_SYSTEMD_DIR}/${GUARD_UNIT_NAME}" /usr/local/bin/sentinel-guard
    run_cmd systemctl daemon-reload

    local hosts_cleanup_py="from sentinel.guard.hosts import remove_hosts_block; remove_hosts_block()"
    local py_bin="python3"
    if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
        py_bin="${REPO_ROOT}/.venv/bin/python"
    fi
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] Limpiar bloque '# >>> SENTINEL-START >>>' de /etc/hosts"
    else
        PYTHONPATH="${REPO_ROOT}/src" "${py_bin}" -c "${hosts_cleanup_py}" || true
    fi
}

do_status() {
    log_info "Estado de ${USER_UNIT_NAME} (usuario):"
    systemctl --user status "${USER_UNIT_NAME}" --no-pager 2>&1 || true
    echo ""
    log_info "Estado de ${GUARD_UNIT_NAME} (sistema):"
    systemctl status "${GUARD_UNIT_NAME}" --no-pager 2>&1 || true
}

if [[ "$#" -lt 1 ]]; then
    usage
    exit 1
fi

ACTION="$1"
shift

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --uid)
            [[ "$#" -lt 2 ]] && { echo "Falta argumento para --uid" >&2; exit 1; }
            TARGET_UID="$2"
            shift 2
            ;;
        --no-start)
            ENABLE_NOW=0
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Opción desconocida: $1" >&2
            usage
            exit 1
            ;;
    esac
done

case "${ACTION}" in
    install-user)
        do_install_user
        ;;
    uninstall-user)
        do_uninstall_user
        ;;
    install-guard)
        do_install_guard
        ;;
    uninstall-guard)
        do_uninstall_guard
        ;;
    status)
        do_status
        ;;
    -h|--help)
        usage
        ;;
    *)
        echo "Acción desconocida: ${ACTION}" >&2
        usage
        exit 1
        ;;
esac
