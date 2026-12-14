// sentinel — Script dinámico de control de ventanas para KWin 6 (KDE Plasma 6 Wayland)
// Generado automáticamente por KWin6Adapter.render_enforcer_script().
// Política D-06: minimizar ventana no permitida y restaurar foco; cierre limpio (closeWindow) solo por insistencia.

(function () {
    "use strict";

    var ALLOWED_APPS = __ALLOWED_APPS_JSON__;
    var IMMUTABLE_APPS = __IMMUTABLE_APPS_JSON__;
    var PROTECTED_WINDOW_TYPES = __PROTECTED_TYPES_JSON__;
    var EXIT_GATE_ONLY = __EXIT_GATE_ONLY_JSON__;
    var INSISTENCE_THRESHOLD = __INSISTENCE_THRESHOLD_JSON__;
    var INSISTENCE_WINDOW_MS = __INSISTENCE_WINDOW_MS_JSON__;
    var DBUS_SERVICE = __DBUS_SERVICE_JSON__;
    var DBUS_EVENTS_PATH = __DBUS_EVENTS_PATH_JSON__;
    var DBUS_EVENTS_INTERFACE = __DBUS_EVENTS_INTERFACE_JSON__;

    var MAX_TRANSIENT_DEPTH = 8;
    var ADDED_ACTIVATE_DEDUP_MS = 150;

    function normalizeId(value) {
        if (value === null || value === undefined) {
            return "";
        }
        var text = String(value).trim().toLowerCase();
        if (text.length >= 8 && text.slice(-8) === ".desktop") {
            text = text.slice(0, -8);
        }
        return text;
    }

    function buildLookupMap(items) {
        var map = Object.create(null);
        for (var i = 0; i < items.length; i += 1) {
            var key = normalizeId(items[i]);
            if (key) {
                map[key] = true;
            }
        }
        return map;
    }

    var ALLOWED_MAP = buildLookupMap(ALLOWED_APPS);
    var IMMUTABLE_MAP = buildLookupMap(IMMUTABLE_APPS);

    var lastAllowedWindow = null;
    var enforcingNow = false;
    var attemptsByApp = Object.create(null);
    var lastAddedByWindowId = Object.create(null);

    function isProtectedSystemType(window) {
        if (!window) {
            return true;
        }
        if (window.specialWindow) {
            return true;
        }
        for (var i = 0; i < PROTECTED_WINDOW_TYPES.length; i += 1) {
            var prop = PROTECTED_WINDOW_TYPES[i];
            if (window[prop]) {
                return true;
            }
        }
        return false;
    }

    function getWindowIdentifiers(window) {
        var ids = [];
        var raw = [window.resourceClass, window.resourceName, window.desktopFileName];
        for (var i = 0; i < raw.length; i += 1) {
            var normalized = normalizeId(raw[i]);
            if (normalized) {
                ids.push(normalized);
            }
        }
        return ids;
    }

    function isDirectAllowed(window) {
        var ids = getWindowIdentifiers(window);
        if (ids.length === 0) {
            return false;
        }
        for (var i = 0; i < ids.length; i += 1) {
            if (IMMUTABLE_MAP[ids[i]]) {
                return true;
            }
        }
        if (EXIT_GATE_ONLY) {
            return false;
        }
        for (var j = 0; j < ids.length; j += 1) {
            if (ALLOWED_MAP[ids[j]]) {
                return true;
            }
        }
        return false;
    }

    function isWindowAllowed(window) {
        if (!window || window.deleted) {
            return true;
        }
        if (isProtectedSystemType(window)) {
            return true;
        }
        if (isDirectAllowed(window)) {
            return true;
        }

        // Herencia automática de diálogos hijos transitorios (máximo 8 niveles anti-ciclos)
        var current = window;
        var depth = 0;
        var visited = Object.create(null);
        while (current && current.transient && current.transientFor && depth < MAX_TRANSIENT_DEPTH) {
            var currentId = current.internalId ? String(current.internalId) : "";
            if (currentId) {
                if (visited[currentId]) {
                    break;
                }
                visited[currentId] = true;
            }
            var parentWindow = current.transientFor;
            if (!parentWindow || parentWindow === current || parentWindow.deleted) {
                break;
            }
            if (isProtectedSystemType(parentWindow) || isDirectAllowed(parentWindow)) {
                return true;
            }
            current = parentWindow;
            depth += 1;
        }

        return false;
    }

    function isUsableFocusTarget(window) {
        if (!window || window.deleted || window.minimized) {
            return false;
        }
        if (isProtectedSystemType(window)) {
            return false;
        }
        return Boolean(window.normalWindow || window.dialog);
    }

    function recordInsistenceAttempt(appKey, nowMs) {
        var history = attemptsByApp[appKey] || [];
        var cutoff = nowMs - INSISTENCE_WINDOW_MS;
        var recent = [];
        for (var i = 0; i < history.length; i += 1) {
            if (history[i] >= cutoff) {
                recent.push(history[i]);
            }
        }
        recent.push(nowMs);
        attemptsByApp[appKey] = recent;
        return recent.length;
    }

    function restoreFocusToLastAllowed(blockedWindow) {
        if (
            lastAllowedWindow &&
            lastAllowedWindow !== blockedWindow &&
            !lastAllowedWindow.deleted &&
            !lastAllowedWindow.minimized
        ) {
            enforcingNow = true;
            try {
                workspace.activeWindow = lastAllowedWindow;
            } finally {
                enforcingNow = false;
            }
        }
    }

    function enforceWindow(window, eventSource) {
        if (!window || window.deleted) {
            return;
        }

        if (isWindowAllowed(window)) {
            if (isUsableFocusTarget(window)) {
                if (eventSource === "activated" || !lastAllowedWindow || window === workspace.activeWindow) {
                    lastAllowedWindow = window;
                }
            }
            return;
        }

        if (eventSource === "initial") {
            if (!window.minimized) {
                window.minimized = true;
            }
            return;
        }

        var nowMs = Date.now();
        var winId = window.internalId ? String(window.internalId) : "";
        if (eventSource === "activated" && winId && lastAddedByWindowId[winId]) {
            var elapsed = nowMs - lastAddedByWindowId[winId];
            delete lastAddedByWindowId[winId];
            if (elapsed >= 0 && elapsed < ADDED_ACTIVATE_DEDUP_MS) {
                if (!window.minimized) {
                    window.minimized = true;
                }
                restoreFocusToLastAllowed(window);
                return;
            }
        }
        if (eventSource === "added" && winId) {
            lastAddedByWindowId[winId] = nowMs;
        }

        var appClass = window.resourceClass ? String(window.resourceClass) : "";
        var desktopFile = window.desktopFileName ? String(window.desktopFileName) : "";
        var caption = window.caption ? String(window.caption) : "";
        var appKey =
            normalizeId(appClass) ||
            normalizeId(desktopFile) ||
            normalizeId(window.resourceName) ||
            "unknown";

        var attempts = recordInsistenceAttempt(appKey, nowMs);
        var action = "MINIMIZED";

        window.minimized = true;
        if (attempts >= INSISTENCE_THRESHOLD) {
            action = "CLOSED_INSISTENCE";
            window.closeWindow();
        }

        restoreFocusToLastAllowed(window);

        callDBus(
            DBUS_SERVICE,
            DBUS_EVENTS_PATH,
            DBUS_EVENTS_INTERFACE,
            "NotifyBlocked",
            String(appClass),
            String(desktopFile),
            String(caption),
            String(action),
            Number(attempts)
        );
    }

    function initialSweep() {
        var active = workspace.activeWindow;
        if (active && !active.deleted && isWindowAllowed(active) && isUsableFocusTarget(active)) {
            lastAllowedWindow = active;
        }

        var windows = workspace.windowList();
        for (var i = 0; i < windows.length; i += 1) {
            var win = windows[i];
            if (!win || win.deleted) {
                continue;
            }
            if (isWindowAllowed(win)) {
                if (!lastAllowedWindow && isUsableFocusTarget(win)) {
                    lastAllowedWindow = win;
                }
            } else if (!win.minimized) {
                win.minimized = true;
            }
        }

        if (active && !active.deleted && !isWindowAllowed(active)) {
            restoreFocusToLastAllowed(active);
        }
    }

    workspace.windowActivated.connect(function (window) {
        if (enforcingNow) {
            return;
        }
        enforceWindow(window, "activated");
    });

    workspace.windowAdded.connect(function (window) {
        if (enforcingNow) {
            return;
        }
        enforceWindow(window, "added");
    });

    initialSweep();
})();
