(() => {
    "use strict";

    const state = {
        session: null,
        csrf: "",
        route: "admin/overview",
        userId: null,
        user: null,
        userTab: "actions",
        currentServerOrder: [],
        search: "",
        userFilters: { status: "", type: "", online: false },
        lastUpdated: null,
        busy: false,
        initialAnimationDone: false,
        settingsTab: "general",
        updateWaiting: false,
    };

    const USER_PRIVACY_KEY = "lumica.admin.users.hide-identifiers";
    const DEMO_MODE_KEY = "lumica.admin.demo-mode";
    let hideUserIdentifiers = false;
    let demoMode = false;
    try { hideUserIdentifiers = sessionStorage.getItem(USER_PRIVACY_KEY) === "1"; } catch (_) { /* хранилище недоступно */ }
    try { demoMode = sessionStorage.getItem(DEMO_MODE_KEY) === "1"; } catch (_) { /* хранилище недоступно */ }
    const APPLICATIONS_HIDDEN_KEY = "lumica.admin.applications.hidden";
    let applicationsHidden = false;
    try { applicationsHidden = localStorage.getItem(APPLICATIONS_HIDDEN_KEY) === "1"; } catch (_) { /* хранилище недоступно */ }

    const $ = (selector, root = document) => root.querySelector(selector);
    const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
    const workspace = $("#workspace");
    const authView = $("#auth-view");
    const appView = $("#admin-app");
    const toastRegion = $("#toast-region");
    const modalRoot = $("#modal-root");

    function esc(value) {
        return String(value ?? "").replace(/[&<>"']/g, (char) => ({
            "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
        }[char]));
    }

    function fmtDate(value, withTime = false) {
        if (!value) return "—";
        const date = new Date(value);
        if (Number.isNaN(date.getTime())) return esc(value);
        return new Intl.DateTimeFormat("ru-RU", withTime
            ? { dateStyle: "medium", timeStyle: "short" }
            : { dateStyle: "medium" }).format(date);
    }

    function money(value) {
        if (value === null || value === undefined || value === "") return "—";
        const number = Number(value);
        return Number.isFinite(number)
            ? new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 2 }).format(number) + " ₽"
            : esc(value);
    }

    function number(value) {
        if (value === null || value === undefined || value === "") return "—";
        return new Intl.NumberFormat("ru-RU", { maximumFractionDigits: 1 }).format(Number(value));
    }

    function badge(label, tone = "neutral") {
        return `<span class="pill ${esc(tone === "neutral" ? "" : tone)}">${esc(label || "Неизвестно")}</span>`;
    }

    function toast(message, type = "success") {
        const el = document.createElement("div");
        el.className = `toast ${type === "error" ? "error" : type === "success" ? "success" : ""}`;
        el.textContent = message;
        toastRegion.append(el);
        window.setTimeout(() => el.remove(), 3400);
    }

    function setLoading(message = "Загружаем данные…") {
        if (state.route === "admin/overview" && !state.initialAnimationDone) {
            workspace.innerHTML = `<section class="dashboard-skeleton" aria-hidden="true"><div class="skeleton-heading"><i></i><i></i></div><div class="skeleton-stats">${Array.from({ length: 4 }, (_, index) => `<div class="skeleton-card" style="--card-order:${index}"><i></i><b></b><small></small></div>`).join("")}</div><div class="skeleton-panels"><div class="skeleton-card"><i></i><span></span><span></span><span></span></div><div class="skeleton-card"><i></i><span></span><span></span><span></span></div></div></section>`;
            return;
        }
        workspace.innerHTML = `<div class="page-loading"><span class="spinner"></span>${esc(message)}</div>`;
    }

    function errorBlock(message, retry = true) {
        workspace.innerHTML = `<section class="panel"><div class="error-state"><div class="empty-icon">!</div>${esc(message)}${retry ? '<div class="mt-16"><button class="button secondary" data-action="refresh">Повторить</button></div>' : ""}</div></section>`;
    }

    async function request(url, options = {}) {
        const method = (options.method || "GET").toUpperCase();
        const headers = new Headers(options.headers || {});
        headers.set("X-Lumica-Web-Admin", "1");
        if (method !== "GET" && method !== "HEAD") {
            headers.set("X-Requested-With", "lumica-support");
            if (state.csrf) headers.set("X-CSRF-Token", state.csrf);
        }
        if (options.body && !(options.body instanceof FormData) && typeof options.body !== "string") {
            headers.set("Content-Type", "application/json");
            options.body = JSON.stringify(options.body);
        }
        const response = await fetch(url, { credentials: "same-origin", cache: "no-store", ...options, method, headers });
        if (options.raw) {
            if (!response.ok) {
                let message = `Ошибка ${response.status}`;
                try { message = (await response.json()).error || message; } catch (_) { /* no-op */ }
                throw new Error(message);
            }
            return response;
        }
        let data;
        try { data = await response.json(); } catch (_) { data = {}; }
        if (!response.ok || data.ok === false) {
            if (response.status === 401) {
                await loadSession();
            }
            throw new Error(data.error || `Ошибка ${response.status}`);
        }
        return data;
    }

    async function publicRequest(url, method = "GET", body = null) {
        const headers = new Headers();
        if (method !== "GET") { headers.set("X-Requested-With", "lumica-support"); if (state.csrf) headers.set("X-CSRF-Token", state.csrf); }
        if (body !== null) headers.set("Content-Type", "application/json");
        const response = await fetch(url, {
            method, headers, credentials: "same-origin", cache: "no-store",
            body: body === null ? undefined : JSON.stringify(body),
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok || data.ok === false) throw new Error(data.error || `Ошибка ${response.status}`);
        return data;
    }

    function fromBase64Url(value) {
        const normalized = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
        const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
        return Uint8Array.from(binary, (char) => char.charCodeAt(0)).buffer;
    }

    function toBase64Url(value) {
        const bytes = new Uint8Array(value);
        let binary = "";
        for (const byte of bytes) binary += String.fromCharCode(byte);
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    }

    function decodePublicKeyOptions(options) {
        const decoded = { ...options, challenge: fromBase64Url(options.challenge) };
        if (options.user) decoded.user = { ...options.user, id: fromBase64Url(options.user.id) };
        for (const key of ["allowCredentials", "excludeCredentials"]) {
            if (Array.isArray(options[key])) {
                decoded[key] = options[key].map((item) => ({ ...item, id: fromBase64Url(item.id) }));
            }
        }
        return decoded;
    }

    function credentialToJSON(credential) {
        const response = credential.response;
        const payload = {
            id: credential.id,
            rawId: toBase64Url(credential.rawId),
            type: credential.type,
            response: {},
        };
        for (const key of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
            if (response[key]) payload.response[key] = toBase64Url(response[key]);
        }
        if (typeof response.getTransports === "function") payload.transports = response.getTransports();
        return payload;
    }

    function requirePasskeySupport() {
        if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential) {
            throw new Error("Passkey доступен в современном браузере на HTTPS. Откройте Lumica по защищённому адресу.");
        }
    }

    async function registerPasskey(name) {
        requirePasskeySupport();
        const data = await publicRequest("/api/web/mfa/passkey/register/options", "POST", {});
        const credential = await navigator.credentials.create({ publicKey: decodePublicKeyOptions(data.options) });
        if (!credential) throw new Error("Регистрация Passkey отменена");
        const payload = credentialToJSON(credential);
        const transports = payload.transports || [];
        delete payload.transports;
        await publicRequest("/api/web/mfa/passkey/register/verify", "POST", {
            credential: payload,
            transports,
            name: String(name || "Passkey").trim().slice(0, 120),
        });
    }

    async function authenticatePasskey() {
        requirePasskeySupport();
        const data = await publicRequest("/api/web/mfa/passkey/auth/options", "POST", {});
        const credential = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(data.options) });
        if (!credential) throw new Error("Проверка Passkey отменена");
        await publicRequest("/api/web/mfa/passkey/auth/verify", "POST", { credential: credentialToJSON(credential) });
    }

    async function loginWithPasskey() {
        requirePasskeySupport();
        const data = await publicRequest("/api/web/login/passkey/options", "POST", {});
        const credential = await navigator.credentials.get({ publicKey: decodePublicKeyOptions(data.options) });
        if (!credential) throw new Error("Вход отменён");
        await publicRequest("/api/web/login/passkey/verify", "POST", { credential: credentialToJSON(credential) });
    }

    function showAuth(html) {
        appView.hidden = true;
        authView.hidden = false;
        authView.innerHTML = html;
    }

    async function loadSession() {
        try {
            const response = await fetch("/api/web/session", { credentials: "same-origin", cache: "no-store" });
            const data = await response.json();
            state.session = data;
            state.csrf = data.csrf_token || "";
            if (!data.authenticated || !data.user) {
                renderLogin(data);
                return;
            }
            if (!data.is_admin) {
                showAuth(`<div class="auth-brand"><span class="brand-mark">L</span><div><h1>Lumica</h1><p>Доступ администратора не предоставлен.</p></div></div><p>Эта учётная запись не имеет административных прав.</p><div class="form-actions"><button class="button secondary" data-action="logout">Выйти</button><a class="button primary" href="/tickets">Открыть поддержку</a></div>`);
                return;
            }
            if (!data.mfa?.passed) {
                renderMfa(data);
                return;
            }
            authView.hidden = true;
            appView.hidden = false;
            $("#profile-name").textContent = data.user.name || "Администратор";
            $("#profile-avatar").textContent = (data.user.name || "L").trim().charAt(0).toUpperCase();
            $("#menu-profile-name").textContent = data.user.name || "Администратор";
            $("#menu-profile-avatar").textContent = (data.user.name || "L").trim().charAt(0).toUpperCase();
            updateHealth();
            const hash = location.hash.replace(/^#\/?/, "");
            if (hash) state.route = hash;
            await renderRoute();
        } catch (error) {
            showAuth(`<div class="auth-brand"><span class="brand-mark">L</span><div><h1>Lumica</h1><p>Административная панель</p></div></div><div class="error-state">Не удалось проверить сессию: ${esc(error.message)}</div><button class="button primary full" data-action="reload">Повторить</button>`);
        }
    }

    function renderLogin(data = {}) {
        const error = new URLSearchParams(location.search).get("error") === "telegram"
            ? "Не удалось завершить вход через Telegram. Повторите попытку."
            : "";
        showAuth(`
            <div class="auth-brand"><span class="brand-mark">L</span><div><h1>Lumica Admin</h1><p>Защищённое рабочее пространство</p></div></div>
            <p>Войдите через Telegram или используйте персональные Support ID и Support Key.</p>
            ${error ? `<p class="auth-error">${esc(error)}</p>` : ""}
            ${data.telegram_login ? '<a class="button primary full" href="/auth/telegram/start">Продолжить через Telegram</a>' : '<div class="notice warning">Telegram Login пока не настроен на сервере.</div>'}
            <button class="button secondary full mt-12" type="button" data-action="login-passkey">Войти по Passkey</button>
            <p class="auth-error" id="passkey-login-error"></p>
            <div class="auth-separator">или через Support ID</div>
            <form class="auth-form" id="web-login-form">
                <label class="form-field"><span class="field-label">Support ID</span><input class="field" name="support_id" autocomplete="username" required placeholder="Ваш логин"></label>
                <label class="form-field"><span class="field-label">Support Key</span><input class="field" type="password" name="support_key" autocomplete="current-password" required placeholder="Ваш ключ"></label>
                <button class="button primary full" type="submit">Войти</button>
                <p class="muted" id="auth-error"></p>
            </form>
        `);
    }

    function renderMfa(data) {
        const mfa = data.mfa || {};
        const passkeyCount = Number(mfa.passkey_count || 0);
        const hasPasskey = passkeyCount > 0;
        const hasTotp = Boolean(mfa.totp_enrolled || mfa.totp_pending || (mfa.enrolled && !Object.hasOwn(mfa, "totp_enrolled")));
        const canEnrollPasskey = Boolean(mfa.can_enroll_passkey);
        const canEnrollTotp = Boolean(mfa.can_enroll);
        const setupRequired = !mfa.enrolled && !canEnrollPasskey && !canEnrollTotp;
        showAuth(`
            <div class="auth-brand"><span class="brand-mark">L</span><div><h1>Подтверждение администратора</h1><p>Дополнительная защита рабочей области</p></div></div>
            <p>Подтвердите вход с помощью Passkey или резервного кода TOTP.</p>
            ${setupRequired ? `<div class="notice warning">Для этой учётной записи MFA ещё не настроена. Выполните первый вход через Telegram или настройте фактор командой scripts/support_mfa.py на сервере.</div>${data.telegram_login ? '<a class="button primary full" href="/auth/telegram/start">Войти через Telegram для настройки</a>' : ''}` : ''}
            ${hasPasskey ? '<button class="button primary full" data-action="mfa-passkey">Подтвердить с помощью Passkey</button><p class="muted">Windows Hello, Touch ID, Face ID или аппаратный ключ безопасности.</p>' : ''}
            ${canEnrollPasskey ? `<div class="panel section-gap"><h3>Настроить Passkey</h3><label class="form-field"><span class="field-label">Название ключа</span><input id="passkey-name-auth" class="field" maxlength="120" value="Этот компьютер"></label><button class="button secondary full mt-12" data-action="register-passkey-auth">Добавить Passkey</button></div>` : ''}
            ${hasTotp ? `<div class="auth-separator">или резервный код TOTP</div><form id="mfa-form" class="auth-form"><label class="form-field"><span class="field-label">Код подтверждения</span><input class="field mono" name="code" inputmode="numeric" autocomplete="one-time-code" minlength="6" maxlength="8" required placeholder="000000"></label><button class="button secondary full" type="submit">Подтвердить код</button><p class="muted" id="auth-error"></p></form>` : canEnrollTotp ? '<button class="button ghost full mt-12" data-action="mfa-setup">Настроить резервный TOTP</button>' : ''}
            <div class="form-actions"><button class="button ghost" data-action="logout">Выйти</button></div>
        `);
    }

    function renderMfaSetup(data) {
        showAuth(`
            <div class="auth-brand"><span class="brand-mark">L</span><div><h1>Настройка TOTP</h1><p>Добавьте аккаунт в приложение-аутентификатор</p></div></div>
            <div class="notice">Отсканируйте QR-код из URI или введите секрет вручную. Не отправляйте его никому.</div>
            <div class="panel section-gap"><span class="field-label">Секрет</span><div class="copy-value"><code id="mfa-secret">${esc(data.secret)}</code><button class="button small secondary" data-action="copy-secret">Копировать</button></div><span class="field-label mt-12">URI</span><code class="mono uri-code">${esc(data.uri)}</code></div>
            <form id="mfa-form" class="auth-form"><label class="form-field"><span class="field-label">Код из приложения</span><input class="field mono" name="code" inputmode="numeric" required minlength="6" maxlength="8" placeholder="000000"></label><button class="button primary full" type="submit">Подтвердить и включить защиту</button><p id="auth-error" class="muted"></p></form>
            <button class="button ghost full" data-action="logout">Выйти</button>
        `);
    }

    function pageHeader(title, subtitle, actions = "") {
        return `<div class="page-heading"><div><h2>${esc(title)}</h2><p>${esc(subtitle || "")}</p></div><div class="button-row">${actions}</div></div>`;
    }

    function panel(title, body, extra = "") {
        return `<section class="panel"><div class="panel-header"><h3>${title}</h3>${extra}</div>${body}</section>`;
    }

    // Блоки из концепта, для которых ещё нет функционала
    function soon(body) {
        return `<div class="soon" tabindex="0" data-tip="Это ещё не работает"><div inert>${body}</div></div>`;
    }
    function soonButton(label) {
        return `<span class="soon-inline" tabindex="0" data-tip="Это ещё не работает"><button class="button secondary" type="button" disabled>${label}</button></span>`;
    }
    const panelTone = (p) => p.health_status === "green" || p.ok ? "success" : p.health_status === "red" ? "danger" : "warning";

    async function loadTraffic(period = state.trafficPeriod || "24h") {
        state.trafficPeriod = period;
        const box = $("#traffic-box");
        if (!box) return;
        $$("[data-period]").forEach((b) => b.classList.toggle("primary", b.dataset.period === period));
        try {
            const data = await request(`/api/admin/traffic?period=${period}`);
            if (!box.isConnected || state.trafficPeriod !== period) return;
            box.innerHTML = trafficChart(data.points || [], period);
        } catch (error) {
            box.innerHTML = `<div class="empty-state">${esc(error.message)}</div>`;
        }
    }

    async function loadServerLoadSummary() {
        const rows = await Promise.all((state.panels || []).slice(0, 6).map(async (panel) => {
            const data = await request(`/api/admin/panels/${encodeURIComponent(panel.id)}/history?period=1h`).catch(() => ({ samples: [] }));
            const latest = [...(data.samples || [])].reverse().find((sample) => sample.ok);
            return { id: panel.id, cpu: latest?.cpu_pct, ram: latest?.mem_pct };
        }));
        rows.forEach(({ id, cpu, ram }) => {
            const target = Array.from(document.querySelectorAll("[data-server-load]")).find((item) => item.dataset.serverLoad === String(id));
            if (!target) return;
            for (const [key, value] of [["cpu", cpu], ["ram", ram]]) {
                const meter = target.querySelector(`[data-metric="${key}"]`);
                const numberValue = Number(value);
                const valid = value != null && Number.isFinite(numberValue);
                const percent = valid ? Math.max(0, Math.min(100, numberValue)) : 0;
                meter.querySelector(".load-meter-track i").style.width = `${percent}%`;
                meter.querySelector(".load-meter-track i").classList.toggle("is-high", percent >= 85);
                meter.querySelector("strong").textContent = valid ? `${number(numberValue)}%` : "—";
            }
        });
    }
    function trafficChart(points, period) {
        const values = points.flatMap((p) => [p.up, p.down]).filter((v) => v !== null);
        if (!values.length) return '<div class="empty-state">Замеров за этот период пока нет</div>';
        const max = Math.max(...values, 1);
        const x = (i) => (i * 600 / Math.max(points.length - 1, 1)).toFixed(1);
        const y = (v) => (195 - v / max * 185).toFixed(1);
        // Пропуски в замерах разрывают линию; одиночный замер виден точкой.
        const path = (key) => points.map((p, i) => {
            if (p[key] === null) return "";
            const start = i === 0 || points[i - 1][key] === null;
            return `${start ? "M" : "L"}${x(i)} ${y(p[key])}${start ? "h0.1" : ""}`;
        }).join("");
        const mbit = (v) => `${(v * 8 / 1e6).toFixed(1)} Мбит/с`;
        const time = (at) => new Date(at).toLocaleString("ru-RU", period === "7d" ? { day: "2-digit", month: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
        const marks = [0, 0.25, 0.5, 0.75, 1].map((f) => `<span>${time(points[Math.round(f * (points.length - 1))].at)}</span>`).join("");
        return `<div class="traffic-legend"><span class="down">● Входящий</span><span class="up">● Исходящий</span><small>макс. ${mbit(max)}</small></div>
            <svg class="traffic" viewBox="0 0 600 200" preserveAspectRatio="none" role="img" aria-label="График трафика"><path class="grid-line" d="M0 10H600M0 56H600M0 103H600M0 149H600M0 195H600"/><path class="in" d="${path("down")}"/><path class="out" d="${path("up")}"/></svg>
            <div class="traffic-axis">${marks}</div>`;
    }

    // Общий статус внизу меню - по состоянию серверов из фонового мониторинга.
    async function updateHealth() {
        let label = "Нет данных", tone = "", note = "Серверы не добавлены";
        try {
            const panels = (await request("/api/admin/status?refresh=0")).panels || [];
            const healthy = panels.filter((p) => panelTone(p) === "success").length;
            if (panels.length) {
                [label, tone] = healthy === panels.length ? ["Хорошо", "good"] : healthy * 2 >= panels.length ? ["Нормально", ""] : ["Плохо", "bad"];
                note = `Серверы: ${healthy} из ${panels.length}`;
            }
        } catch (error) {
            note = "Статус не получен";
        }
        $("#connection-label").textContent = label;
        $("#connection-dot").className = `connection-dot ${tone}`;
        $("#connection-time").textContent = note;
        $(".connection-card").title = `${label}. ${note}`;
    }

    function setSidebar(collapsed) {
        appView.classList.toggle("collapsed", collapsed);
        $("#sidebar-toggle").setAttribute("aria-expanded", String(!collapsed));
        try { localStorage.setItem("lumica-sidebar", collapsed ? "1" : ""); } catch (error) { /* не критично */ }
    }
    $("#sidebar-toggle").addEventListener("click", () => setSidebar(!appView.classList.contains("collapsed")));
    try { setSidebar(localStorage.getItem("lumica-sidebar") === "1"); } catch (error) { /* не критично */ }
    $("#workspace").addEventListener("click", (event) => {
        const button = event.target.closest("[data-period]");
        if (button) loadTraffic(button.dataset.period);
    });
    setInterval(() => { if (!appView.hidden && !document.hidden) updateHealth(); }, 60000);

    function stat(label, value, note = "", icon = "◌", tone = "purple") {
        return `<div class="stat-card stat-accent-${esc(tone)}"><div class="stat-label">${esc(label)}</div><div class="stat-value">${value}</div><div class="stat-foot">${esc(note)}</div><span class="stat-symbol">${icon}</span></div>`;
    }

    function table(headers, rows, empty = "Нет данных") {
        return `<div class="table-wrap"><table><thead><tr>${headers.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows || `<tr><td colspan="${headers.length}" class="empty-state">${esc(empty)}</td></tr>`}</tbody></table></div>`;
    }

    function activeNav() {
        $$(".nav-item").forEach((item) => {
            let active = item.dataset.route === state.route || (state.route.startsWith("users/") && item.dataset.route === "users");
            if (state.route === "admin/payments" && item.dataset.route === "admin/finance") active = true;
            if (["admin/broadcasts", "admin/broadcast-log"].includes(state.route) && item.dataset.route === "admin/notifications") active = true;
            item.classList.toggle("active", active);
        });
    }

    function titleForRoute(route) {
        const titles = {
            users: "Пользователи", "admin/overview": "Главная", "settings/security": "Безопасность", "admin/applications": "Заявки",
            "admin/payments": "Платежи", "admin/finance": "Финансы", "admin/notifications": "Уведомления",
            "admin/broadcasts": "Рассылки", "admin/broadcast-log": "Журнал рассылок", servers: "Сервера", settings: "Настройки",
        };
        return titles[route] || (route.startsWith("users/") ? "Карточка пользователя" : "Lumica Admin");
    }

    async function renderRoute() {
        // Клик во время загрузки не теряем: откроем раздел сразу после текущего.
        if (state.busy) { state.pending = true; return; }
        state.busy = true;
        state.lastUpdated = new Date();
        $("#page-title").textContent = titleForRoute(state.route);
        activeNav();
        setLoading();
        try {
            if (state.route === "admin/overview") await pageOverview();
            else if (state.route === "users") await pageUsers();
            else if (state.route.startsWith("users/")) await pageUserDetail(Number(state.route.split("/")[1]));
            else if (state.route === "admin/applications") await pageApplications();
            else if (state.route === "admin/payments") await pagePayments();
            else if (state.route === "admin/finance") await pageFinance();
            else if (state.route === "admin/notifications" || state.route === "admin/broadcasts") await pageBroadcasts("send");
            else if (state.route === "admin/broadcast-log") await pageBroadcasts("log");
            else if (state.route === "servers") await pageServers();
            else if (state.route === "settings") await pageSettings();
            else if (state.route === "settings/security") await pageSecurity();
            else { state.route = "admin/overview"; await pageOverview(); }
            if (!state.initialAnimationDone) {
                if (state.route !== "admin/overview") {
                    workspace.classList.add("workspace-arrive");
                    window.setTimeout(() => workspace.classList.remove("workspace-arrive"), 520);
                }
                state.initialAnimationDone = true;
            }
            $("#last-update").textContent = `Обновлено ${new Intl.DateTimeFormat("ru-RU", { hour: "2-digit", minute: "2-digit" }).format(state.lastUpdated)}`;
            activeNav();
        } catch (error) {
            errorBlock(error.message || "Не удалось загрузить данные");
        } finally {
            state.busy = false;
            if (state.pending) { state.pending = false; renderRoute(); }
        }
    }

    async function pageOverview() {
        const animateDashboard = !state.initialAnimationDone;
        const [status, usersData, financeData, appsData, paymentsData, onlineData] = await Promise.all([
            request("/api/admin/status?refresh=0"),
            request("/api/admin/users"),
            request("/api/admin/finance/summary").catch(() => ({ summary: null })),
            request("/api/admin/applications").catch(() => ({ applications: [] })),
            request("/api/admin/payment-requests?status=pending").catch(() => ({ data: [] })),
            request("/api/admin/online?cached=1").catch(() => ({})),
        ]);
        const users = usersData.users || [];
        const apps = appsData.applications || [];
        const pendingApps = apps.filter((item) => ["pending", "new", "created"].includes(String(item.status).toLowerCase()));
        const pendingPayments = paymentsData.data || [];
        const panels = status.panels || [];
        const onlineUsers = Array.isArray(onlineData.user_ids) ? onlineData.user_ids.length : (onlineData.count || 0);
        const summary = financeData.summary || {};
        $("#nav-users-count").textContent = users.length || "";
        $("#nav-applications-count").textContent = pendingApps.length || "";
        if ($("#nav-payments-count")) $("#nav-payments-count").textContent = pendingPayments.length || "";
        const tone = panelTone;
        const healthy = panels.filter((p) => tone(p) === "success").length;
        const serverRows = panels.slice(0, 6).map((p) => `<div class="server-row"><div class="server-row-title"><strong>${esc(p.name || p.id)}</strong></div><span class="server-load-stack" data-server-load="${esc(p.id)}"><span class="load-meter" data-metric="cpu"><b>CPU</b><span class="load-meter-track"><i></i></span><strong>—</strong></span><span class="load-meter" data-metric="ram"><b>RAM</b><span class="load-meter-track"><i></i></span><strong>—</strong></span></span>${badge({ success: "Онлайн", danger: "Ошибка", warning: "Внимание" }[tone(p)], tone(p))}</div>`).join("");
        const notices = ["Высокая нагрузка на сервер", "Подписка пользователя продлена", "Сервер восстановлен"].map((t) => `<div class="data-row"><strong>${t}</strong><small>—</small></div>`).join("");
        workspace.classList.toggle("dashboard-content-enter", animateDashboard);
        if (animateDashboard) window.setTimeout(() => workspace.classList.remove("dashboard-content-enter"), 1250);
        workspace.innerHTML = `
            ${pageHeader("Главная панель", "Общая информация о вашей инфраструктуре", '<button class="button secondary" data-action="refresh">↻ Обновить</button>')}
            <div class="grid stats-grid">
                ${stat("Пользователи", number(users.length), "Управляемые записи", "◉")}
                ${stat("Серверы", `${healthy} / ${panels.length}`, !panels.length ? "Не добавлены" : healthy === panels.length ? "Все работают" : "Есть проблемы", "▤", healthy === panels.length ? "green" : "amber")}
                ${stat("Подключения", number(onlineUsers), "Сейчас онлайн", "⌁", "blue")}
                ${stat("Прогноз за месяц", demoMode ? "нихуя" : money(summary.receipts), `Долг: ${demoMode ? "—" : money(summary.debt?.amount)}`, "₽", "amber")}
            </div>
            <div class="grid dash-grid section-gap">
                <div class="dashboard-column">
                    ${panel("График трафика", '<div id="traffic-box"><div class="empty-state">Загрузка…</div></div>', '<div class="button-row">' + [["1h", "1ч"], ["24h", "24ч"], ["7d", "7д"]].map(([v, t]) => `<button class="button small secondary" data-period="${v}">${t}</button>`).join("") + "</div>")}
                    ${panel("Требуют внимания", `<div class="attention"><button type="button" data-route="admin/payments"><strong>${pendingPayments.length}</strong><span>платежей на проверке</span></button><button type="button" data-route="admin/applications"><strong>${pendingApps.length}</strong><span>новых заявок</span></button></div>`)}
                </div>
                <div class="dashboard-column">
                    ${panel("Состояние серверов", `<div class="data-list">${serverRows || '<div class="empty-state">Серверы пока не добавлены</div>'}</div>`, '<button class="button small ghost" data-route="servers">Все →</button>')}
                    ${soon(panel("Уведомления", `<div class="data-list">${notices}</div>`))}
                </div>
            </div>`;
        state.panels = panels;
        loadTraffic();
        loadServerLoadSummary();
        updateHealth();
    }

    async function pageUsers(query = "") {
        const [data, online] = await Promise.all([
            request("/api/admin/users"), request("/api/admin/online?cached=1").catch(() => ({})),
        ]);
        const users = data.users || [];
        const onlineSet = new Set(online.user_ids || []);
        const term = query.trim().toLowerCase();
        const filters = state.userFilters;
        const typeLabels = { personal: "Персональная", family_admin: "Админ семьи", family_member: "Член семьи" };
        const userType = (u) => {
            if (u.is_group_admin) return "family_admin";
            if (u.group_id || u.family || u.subscription_type === "family_member") return "family_member";
            return u.subscription_type === "family_admin" ? "family_admin" : "personal";
        };
        const filtered = users.filter((u) => {
            const matchesTerm = !term || [u.name, u.username, u.telegram_id, u.id].some((v) => String(v ?? "").toLowerCase().includes(term));
            const matchesType = !filters.type || (filters.type === "family" ? userType(u) !== "personal" : userType(u) === filters.type);
            const matchesOnline = !filters.online || onlineSet.has(u.id);
            return matchesTerm && matchesType && matchesOnline;
        });
        const displayUsers = [...filtered];
        if (filters.type === "family") {
            filtered.filter((u) => userType(u) === "family_member").forEach((member) => {
                const admin = users.find((u) => String(u.group_id || "") === String(member.group_id || "") && userType(u) === "family_admin");
                if (admin && !displayUsers.some((u) => u.id === admin.id)) displayUsers.push(admin);
            });
            displayUsers.sort((a, b) => String(a.group_id || ("solo-" + a.id)).localeCompare(String(b.group_id || ("solo-" + b.id)), "ru", { numeric: true }) || Number(userType(b) === "family_admin") - Number(userType(a) === "family_admin") || Number(a.id) - Number(b.id));
        }
        const identifiersHidden = demoMode || hideUserIdentifiers;
        const rows = displayUsers.map((u) => {
            const member = userType(u) === "family_member";
            const source = member ? u.family || {} : u;
            // Серая капсула - значение взято у админа семьи.
            const value = (text) => member && text !== "—" ? `<span class="inherited" title="Из подписки админа семьи">${text}</span>` : text;
            return `
            <tr class="clickable-row ${filters.type === "family" ? (userType(u) === "family_admin" ? "family-admin-row" : "family-member-row") : ""}" data-open-user="${u.id}">
                <td><div class="user-cell"><span class="table-avatar">${esc((u.name || u.username || "?").slice(0, 1).toUpperCase())}</span><div><strong>${esc(u.name || "Без имени")}</strong><small>${identifiersHidden ? "\u2022\u2022\u2022\u2022" : u.username ? `@${esc(u.username)}` : `Telegram ID ${esc(u.telegram_id || "\u2014")}`}</small></div></div></td>
                <td>${typeLabels[userType(u)]}</td>
                <td title="${esc(onlineSet.has(u.id) ? "Клиент в сети" : online.last_seen?.[u.id] ? `Последняя активность: ${fmtDate(new Date(Number(online.last_seen[u.id])), true)}` : "Клиент не в сети, время последней активности неизвестно")}">${onlineSet.has(u.id) ? badge("Онлайн", "success") : badge("Не в сети")}</td>
                <td>${value(fmtDate(source.access_until))}</td><td>${demoMode ? "—" : value(money(source.price_amount))}</td>
                <td>${number((u.servers || []).length)}</td>
            </tr>`;
        }).join("");
        workspace.innerHTML = `${pageHeader("Пользователи", "Поиск и управление клиентами, подписками и устройствами.", `<span class="muted">${filtered.length} из ${users.length}</span><button class="button primary" data-action="create-user">＋ Добавить пользователя</button>`)}
            <section class="panel"><div class="toolbar users-toolbar"><div class="toolbar-left"><input class="field" id="users-filter" value="${esc(query)}" placeholder="Имя, username или Telegram ID"><button class="button secondary" data-action="users-search">Найти</button>
                <select class="select filter-select" id="users-type-filter"><option value="">Все типы</option><option value="personal" ${filters.type === "personal" ? "selected" : ""}>Персональные</option><option value="family_admin" ${filters.type === "family_admin" ? "selected" : ""}>Админы семьи</option><option value="family_member" ${filters.type === "family_member" ? "selected" : ""}>Члены семьи</option></select>
                <label class="checkbox-row"><input id="users-online-filter" type="checkbox" ${filters.online ? "checked" : ""}> Только онлайн</label></div><div class="toolbar-right"><button class="button ghost" data-action="users-reset">Сбросить</button></div></div>
            <div class="users-filter-bar" aria-label="\u0424\u0438\u043b\u044c\u0442\u0440\u044b \u043f\u043e\u043b\u044c\u0437\u043e\u0432\u0430\u0442\u0435\u043b\u0435\u0439"><span class="users-filter-label">\u0422\u0438\u043f</span>${[["", "\u0412\u0441\u0435"], ["personal", "\u041f\u0435\u0440\u0441\u043e\u043d\u0430\u043b\u044c\u043d\u044b\u0435"], ["family", "\u0421\u0435\u043c\u044c\u0438"]].map(([value, label]) => `<button type="button" class="filter-chip ${filters.type === value ? "active" : ""}" data-user-type="${value}" aria-pressed="${filters.type === value}">${label}</button>`).join("")}<button type="button" class="filter-chip ${filters.online ? "active" : ""}" data-user-online aria-pressed="${filters.online}"><span class="filter-chip-dot"></span>\u041e\u043d\u043b\u0430\u0439\u043d</button><button type="button" class="filter-chip privacy-chip ${identifiersHidden ? "active" : ""}" data-user-privacy aria-pressed="${identifiersHidden}" ${demoMode ? "disabled" : ""}>${demoMode ? "\u25c9 \u0414\u0435\u043c\u043e-\u0440\u0435\u0436\u0438\u043c" : identifiersHidden ? "\u25c9 \u0414\u0430\u043d\u043d\u044b\u0435 \u0441\u043a\u0440\u044b\u0442\u044b" : "\u25ce \u0421\u043a\u0440\u044b\u0442\u044c \u0434\u0430\u043d\u043d\u044b\u0435"}</button></div>
            ${table(["Пользователь", "Тип подписки", "Подключение", "Окончание", "Стоимость", "Сервера"], rows, "Пользователи не найдены")}</section>`;
    }

    async function pageUserDetail(userId) {
        if (!Number.isInteger(userId) || userId < 1) throw new Error("Некорректный ID пользователя");
        const [overviewData, bindingData, deviceData, eventData, onlineData] = await Promise.all([
            request(`/api/admin/users/${userId}/overview`),
            request(`/api/admin/users/${userId}/bindings`).catch(() => ({ bindings: [] })),
            request(`/api/admin/devices?user_id=${userId}`).catch(() => ({ devices: [], records: [] })),
            request(`/api/admin/audit/events?limit=100`).catch(() => ({ events: [] })),
            request("/api/admin/online?cached=1").catch(() => ({})),
        ]);
        const data = overviewData.overview || overviewData;
        state.user = data;
        const user = data.user || {};
        const sub = data.subscription || {};
        const group = data.group;
        const devices = deviceData.devices || [];
        const records = (deviceData.records || []).filter((x) => Number(x.user_id) === userId);
        const bindings = bindingData.bindings || bindingData.accounts || [];
        const isOnline = (onlineData.user_ids || []).includes(userId);
        const lastSeen = Number(onlineData.last_seen?.[userId] || 0);
        const events = (eventData.events || []).filter((x) => x.subject_user_id === userId);
        const tabs = [["actions", "Действия"], ["renew", "\u041f\u043e\u0434\u043f\u0438\u0441\u043a\u0430"], ["subscriptions", "Подписки"], ["group", "Группа"], ["devices", "Устройства"], ["history", "История"]];
        if (!group) {
            tabs.splice(tabs.findIndex(([key]) => key === "group"), 1);
            if (state.userTab === "group") state.userTab = "actions";
        }
        const tab = state.userTab;
        let body = "";
        if (tab === "actions") body = `
            <div class="client-identity-card"><div><span class="field-label">Имя</span><strong>${esc(user.name || "Без имени")}</strong></div><div><span class="field-label">Username</span><strong>${user.username ? `@${esc(user.username)}` : "—"}</strong></div><div><span class="field-label">Telegram ID</span><strong class="mono">${esc(user.telegram_id || "—")}</strong></div><button class="button secondary" type="button" data-action="edit-user-identity">Изменить идентификацию</button></div>
            <div class="button-row section-gap"><span class="muted">Статус подписки</span>${badge(sub.status || "не задан", sub.status === "active" ? "success" : "warning")}${sub.is_frozen ? badge("Заморожена", "danger") : ""}<button class="button small secondary" type="button" data-action="toggle-freeze" data-user-id="${userId}" data-frozen="${sub.is_frozen ? "1" : "0"}">${sub.is_frozen ? "Разморозить" : "Заморозить"}</button></div>
            `;
        else if (tab === "renew") body = `
            <div class="subscription-overview">
                <section class="subscription-overview-card subscription-kind-card"><div><span class="field-label">\u0422\u0438\u043f \u043f\u043e\u0434\u043f\u0438\u0441\u043a\u0438</span><strong>${esc({ personal: "\u041b\u0438\u0447\u043d\u0430\u044f", family_admin: "\u0410\u0434\u043c\u0438\u043d \u0441\u0435\u043c\u044c\u0438", family_member: "\u0427\u043b\u0435\u043d \u0441\u0435\u043c\u044c\u0438" }[user.subscription_type] || "\u041b\u0438\u0447\u043d\u0430\u044f")}</strong></div><button class="button secondary" type="button" data-action="edit-user-type">\u0418\u0437\u043c\u0435\u043d\u0438\u0442\u044c \u0442\u0438\u043f</button></section>
                <section class="subscription-overview-card"><div class="subscription-card-heading"><div><h3>\u0421\u0440\u043e\u043a \u043f\u043e\u0434\u043f\u0438\u0441\u043a\u0438</h3><p>\u0414\u0430\u0442\u0430 \u043e\u043a\u043e\u043d\u0447\u0430\u043d\u0438\u044f \u0438 \u0433\u0440\u0430\u0444\u0438\u043a \u043e\u043f\u043b\u0430\u0442\u044b</p></div><button class="button small secondary" type="button" data-action="edit-subscription-renewal">\u0418\u0437\u043c\u0435\u043d\u0438\u0442\u044c</button></div><div class="subscription-read-values"><div><span>\u0414\u0435\u0439\u0441\u0442\u0432\u0443\u0435\u0442 \u0434\u043e</span><strong>${fmtDate(sub.access_until)}</strong></div><div><span>\u0414\u0435\u043d\u044c \u043e\u043f\u043b\u0430\u0442\u044b</span><strong>${sub.billing_day ? `\u041a\u0430\u0436\u0434\u043e\u0435 ${number(sub.billing_day)} \u0447\u0438\u0441\u043b\u043e` : "\u041d\u0435 \u0437\u0430\u0434\u0430\u043d"}</strong></div></div></section>
                <section class="subscription-overview-card"><div class="subscription-card-heading"><div><h3>\u041f\u0430\u0440\u0430\u043c\u0435\u0442\u0440\u044b \u043f\u043e\u0434\u043f\u0438\u0441\u043a\u0438</h3><p>\u0421\u0442\u0430\u0442\u0443\u0441, \u0446\u0435\u043d\u0430 \u0438 \u0440\u0435\u043a\u0432\u0438\u0437\u0438\u0442\u044b</p></div><button class="button small secondary" type="button" data-action="edit-subscription-settings">\u0418\u0437\u043c\u0435\u043d\u0438\u0442\u044c</button></div><div class="subscription-read-values"><div><span>\u0421\u0442\u0430\u0442\u0443\u0441</span><strong>${badge(sub.status || "\u041d\u0435 \u0437\u0430\u0434\u0430\u043d", sub.status === "active" ? "success" : "warning")}${sub.is_frozen ? ` ${badge("\u0417\u0430\u043c\u043e\u0440\u043e\u0436\u0435\u043d\u0430", "danger")}` : ""}</strong></div><div><span>\u0421\u0442\u043e\u0438\u043c\u043e\u0441\u0442\u044c</span><strong>${money(sub.price_amount)}</strong></div><div class="subscription-read-wide"><span>\u0420\u0435\u043a\u0432\u0438\u0437\u0438\u0442\u044b / \u043a\u043e\u043c\u043c\u0435\u043d\u0442\u0430\u0440\u0438\u0439</span><strong>${esc(sub.billing_details || "\u041d\u0435 \u0437\u0430\u0434\u0430\u043d\u044b")}</strong></div><div class="subscription-read-wide"><span>\u0417\u0430\u043c\u0435\u0442\u043a\u0438</span><strong>${esc(sub.notes || "\u041d\u0435\u0442 \u0437\u0430\u043c\u0435\u0442\u043e\u043a")}</strong></div></div></section>
            </div>`;
        else if (tab === "subscriptions") {
            const sourceRows = bindings.map((b) => `<tr><td>${esc(b.panel_name || b.panel_id || "Панель")}</td><td>${esc(b.identifier || b.email || b.username || "—")}</td><td>${badge(b.status || "—", b.status === "active" ? "success" : "warning")}</td></tr>`).join("");
            state.currentServerOrder = (data.server_priority?.servers || []).map((item) => item.panel_id);
            const orderRows = (data.server_priority?.servers || []).map((item, index) => `<div class="data-row"><div><strong>${index === 0 ? "Primary" : `Fallback ${index}`}</strong><small>${esc(item.name || item.panel_id)}</small></div><div class="button-row"><button class="button small secondary" data-order-up="${index}" ${index === 0 ? "disabled" : ""}>↑</button><button class="button small secondary" data-order-down="${index}" ${index === state.currentServerOrder.length - 1 ? "disabled" : ""}>↓</button></div></div>`).join("");
            body = `<div class="grid two-col section-gap"><div>${panel("Primary / Fallback", `<div id="server-order-list" class="data-list">${orderRows || '<div class="empty-state">Серверы для пользователя не определены</div>'}</div><div class="button-row mt-12"><button class="button primary" data-action="save-server-order" data-user-id="${userId}">Сохранить порядок</button><button class="button ghost" data-action="reset-server-order" data-user-id="${userId}">Автовыбор</button></div>`)}</div><div>${panel("Мульти-подписка", `<p class="muted">Обновить источники, проверить статус и получить персональную ссылку.</p><div class="button-row"><button class="button primary" data-action="load-bulk" data-user-id="${userId}">Обновить данные</button><button class="button secondary" data-action="bulk-probe" data-user-id="${userId}">Проверить источники</button></div><div id="bulk-result" class="section-gap"></div>`)}</div></div><div class="section-gap">${panel("Подключения", table(["Панель", "Клиент", "Статус"], sourceRows, "Привязки не найдены"), `<button class="button small primary" data-action="add-user-subscription" data-user-id="${userId}">＋ Добавить подключение</button>`)}</div>`;
        } else if (tab === "group") {
            const members = (data.administered_groups || []).flatMap((g) => (g.members || []).map((m) => `<tr><td>${esc(g.name || `Группа #${g.id}`)}</td><td>${esc(m.name || `#${m.id}`)}</td><td>${esc(m.username ? `@${m.username}` : "—")}</td><td>${badge(m.subscription_status || "—")}</td><td><button class="button small secondary" data-open-user="${m.id}">Открыть</button></td></tr>`)).join("");
            body = group ? `<div class="kv-grid"><div class="kv"><span>Группа</span><strong>${esc(group.name || `#${group.id}`)}</strong></div><div class="kv"><span>Администратор</span><strong>${esc(group.admin_name || "—")}</strong></div><div class="kv"><span>Роль</span><strong>${group.is_admin ? "Администратор" : "Участник"}</strong></div></div>` : '<div class="empty-state">Пользователь не состоит в группе.</div>';
            body += `<div class="section-gap">${table(["Группа", "Участник", "Username", "Подписка", ""], members, "Нет участников в группах пользователя")}</div>`;
        } else if (tab === "devices") {
            const deviceRows = devices.map((d) => `<tr><td>${esc(d.model || "Неизвестное устройство")}</td><td>${esc([d.os, d.os_version].filter(Boolean).join(" ") || "—")}</td><td>${number(d.hwid_count)}</td><td>${fmtDate(d.first_seen)}</td><td>${fmtDate(d.last_seen)}</td><td>${esc((d.apps || []).join(", ") || "—")}</td></tr>`).join("");
            body = table(["Модель", "ОС", "HWID", "Первое обнаружение", "Последнее", "Клиенты"], deviceRows, "Устройства не обнаружены");
            body += `<p class="muted mt-12">Показано ${records.length} исходных записей обнаружения. Удаление HWID доступно только отдельной операцией и может повлиять на подключение.</p>`;
        } else {
            body = table(["Дата", "Действие", "Автор", "Изменения"], events.map((e) => `<tr><td>${fmtDate(e.created_at, true)}</td><td>${esc(e.action)}</td><td>${esc(e.actor || "—")}</td><td>${esc(JSON.stringify(e.changes || {}))}</td></tr>`).join(""), "В истории пока нет событий");
        }
        workspace.innerHTML = `
            <div class="breadcrumbs"><button class="button ghost small" data-route="users">← Пользователи</button><span>/</span><span>Пользователь #${userId}</span></div>
            <div class="user-profile-head"><span class="profile-avatar large">${esc((user.name || user.username || "?").slice(0,1).toUpperCase())}</span><div class="user-profile-main"><h2>${esc(user.name || "Без имени")}</h2><p>${user.username ? `@${esc(user.username)} · ` : ""}Telegram ID: ${esc(user.telegram_id || "—")} · Внутренний ID: ${userId}</p><div class="client-online-state">${badge(isOnline ? "В сети" : "Не в сети", isOnline ? "success" : "neutral")}${!isOnline ? `<small>Последняя активность: ${lastSeen ? fmtDate(new Date(lastSeen), true) : "неизвестна"}</small>` : ""}</div></div><div>${badge(sub.status || "без подписки", sub.status === "active" ? "success" : "warning")}</div></div>
            <div class="grid stats-grid compact-stats">${stat("До окончания", fmtDate(sub.access_until), "Подписка", "◷")}${stat("Стоимость", money(sub.price_amount), "За период", "₽", "green")}${stat("Устройства", number(devices.length), "Обнаружено", "⌘", "blue")}${stat("Подключения", number(data.connections?.active), `из ${number(data.connections?.limit)} доступных`, "⌁", "purple")}</div>
            <div class="subnav">${tabs.map(([key, label]) => `<button class="${tab === key ? "active" : ""}" data-user-tab="${key}">${label}</button>`).join("")}</div>
            ${panel(tabs.find((x) => x[0] === tab)?.[1] || "Данные", body)}
        `;
    }

    async function pageApplications() {
        const data = await request("/api/admin/applications");
        const items = data.applications || [];
        const rows = applicationsHidden ? "" : items.map((item) => `<tr><td><strong>${esc(item.full_name || item.tg_name || `Заявка #${item.id}`)}</strong><small>${item.username ? `@${esc(item.username)}` : `Telegram ID ${esc(item.telegram_id || "—")}`}</small></td><td>${esc(item.subscription_type || item.type || "—")}</td><td>${fmtDate(item.created_at, true)}</td><td>${badge(item.status || "—", ["approved", "accepted"].includes(item.status) ? "success" : ["rejected", "cancelled"].includes(item.status) ? "danger" : "warning")}</td><td>${item.status === "pending" || item.status === "new" ? `<div class="button-row"><button class="button small primary" data-action="approve-application" data-id="${item.id}">Одобрить</button><button class="button small danger" data-action="reject-application" data-id="${item.id}">Отклонить</button></div>` : "—"}</td></tr>`).join("");
        const hiddenBody = `<div class="applications-hidden-state"><span aria-hidden="true">◉</span><strong>Заявки скрыты</strong><small>Нажмите «Показать заявки», чтобы открыть список.</small></div>`;
        const visibilityButton = `<button type="button" class="button small secondary" data-action="toggle-applications-visibility" aria-pressed="${applicationsHidden}">${applicationsHidden ? "Показать заявки" : "Скрыть заявки"}</button>`;
        workspace.innerHTML = `${pageHeader("Заявки", "Заявки на подключение из Telegram. Решение синхронизируется с ботом.", `<span class="muted">Всего: ${items.length}</span>${visibilityButton}`)}${panel("Все заявки", applicationsHidden ? hiddenBody : table(["Заявитель", "Тип", "Создана", "Статус", "Действия"], rows, "Заявок пока нет"))}`;
    }

    async function pagePayments() {
        const data = await request("/api/admin/payment-requests");
        const items = data.data || [];
        const rows = items.map((item) => `<tr><td><strong>${demoMode ? "••••" : esc(item.payer_name || `Плательщик #${item.payer_user_id}`)}</strong><small>${demoMode ? "••••" : item.payer_username ? `@${esc(item.payer_username)}` : `Telegram ID ${esc(item.payer_telegram_id || "—")}`}</small></td><td>${demoMode ? "—" : money(item.amount)}</td><td>${demoMode ? "—" : (item.subscriptions || []).map((s) => esc(s.user_name)).join(", ") || "—"}</td><td>${demoMode ? "—" : fmtDate(item.created_at, true)}</td><td>${badge(item.status, item.status === "extended" ? "success" : item.status === "rejected" ? "danger" : item.status === "pending" ? "warning" : "neutral")}</td><td><div class="button-row">${item.has_receipt && !demoMode ? `<button class="button small secondary" data-action="receipt" data-id="${item.id}">Чек</button>` : ""}${item.status === "pending" ? `<button class="button small primary" data-action="confirm-payment" data-id="${item.id}">Подтвердить</button><button class="button small danger" data-action="reject-payment" data-id="${item.id}">Отклонить</button>` : item.status === "confirmed" ? `<button class="button small primary" data-action="extend-payment" data-id="${item.id}">Продлить</button><button class="button small secondary" data-action="skip-payment" data-id="${item.id}">Пропустить</button>` : "—"}</div></td></tr>`).join("");
        workspace.innerHTML = `${pageHeader("Финансы · Платёжные заявки", "Проверка платежных заявок. Оригиналы чеков остаются в Telegram и не сохраняются на VPS.", `<button class="button secondary" data-route="admin/finance">← К финансам</button>`)}<div class="subnav"><button data-route="admin/finance">Прогноз</button><button class="active" data-route="admin/payments">Платёжные заявки</button></div>${panel("Платёжные заявки", table(["Плательщик", "Сумма", "За кого", "Дата", "Статус", "Действия"], rows, "Платёжных заявок пока нет"))}`;
    }

    async function pageFinance() {
        const [data, paymentData] = await Promise.all([request("/api/admin/finance/summary"), request("/api/admin/payment-requests?status=pending").catch(() => ({ data: [] }))]);
        const s = data.summary || {};
        const byDay = s.by_day || {};
        const debtors = s.debtors || [];
        const days = Object.entries(byDay).map(([key, v]) => `<div class="data-row"><div><strong>${key === "none" ? "Без дня оплаты" : key === "other" ? "Другие даты" : `День ${key}`}</strong><small>${number(v.payers)} плательщиков</small></div><div class="data-row-value">${demoMode ? "—" : money(v.amount)}</div></div>`).join("");
        const debtorRows = debtors.map((d) => `<tr><td><strong>${demoMode ? "••••" : esc(d.name)}</strong><small>${demoMode ? "••••" : d.username ? `@${esc(d.username)}` : `ID ${d.user_id}`}</small></td><td>${demoMode ? "—" : money(d.amount)}</td><td>${demoMode ? "—" : number(d.periods)}</td><td>${demoMode ? "—" : fmtDate(d.due_date)}</td><td>${demoMode ? "—" : `<button class="button small secondary" data-open-user="${d.user_id}">Профиль</button>`}</td></tr>`).join("");
        const paymentRows = (paymentData.data || []).map((item) => `<tr><td><strong>${demoMode ? "••••" : esc(item.payer_name || `\u041f\u043b\u0430\u0442\u0435\u043b\u044c\u0449\u0438\u043a #${item.payer_user_id}`)}</strong><small>${demoMode ? "••••" : item.payer_username ? `@${esc(item.payer_username)}` : `Telegram ID ${esc(item.payer_telegram_id || "\u2014")}`}</small></td><td>${demoMode ? "—" : money(item.amount)}</td><td>${demoMode ? "—" : (item.subscriptions || []).map((sub) => esc(sub.user_name)).join(", ") || "\u2014"}</td><td>${demoMode ? "—" : fmtDate(item.created_at, true)}</td><td>${item.has_receipt && !demoMode ? `<button class="button small secondary" data-action="receipt" data-id="${item.id}">\u0427\u0435\u043a</button>` : "—"}</td><td><div class="button-row"><button class="button small primary" data-action="confirm-payment" data-id="${item.id}">\u041f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u0442\u044c</button><button class="button small danger" data-action="reject-payment" data-id="${item.id}">\u041e\u0442\u043a\u043b\u043e\u043d\u0438\u0442\u044c</button></div></td></tr>`).join("");
        workspace.innerHTML = `${pageHeader("Финансы", "Прогноз подписочных поступлений, расходы и задолженность.", `${soonButton("Рассчитать заново")}${soonButton("Экспорт")}<button class="button secondary" data-route="admin/payments">Платёжные заявки →</button>`)}
            <div class="finance-section-bar"><div class="subnav"><button class="active" data-route="admin/finance">Прогноз</button><button data-route="admin/payments">Платёжные заявки</button></div><div class="finance-calculated"><span>Расчёт на</span><strong>${fmtDate(s.today)}</strong></div></div>
            <div class="grid stats-grid">${stat("Ожидаемые поступления", demoMode ? "нихуя" : money(s.receipts), demoMode ? "Все суммы скрыты" : `${number(s.payers)} плательщиков`, "↗", "green")}${stat("Расходы", demoMode ? "дохуя" : money(s.expenses), demoMode ? "Все суммы скрыты" : "Регулярные расходы в месяц", "↘", "amber")}${stat("Результат", demoMode ? '<span class="demo-negative-infinity">↘ −∞</span>' : money(s.income), demoMode ? "Расчёт скрыт" : "Поступления минус расходы", "₽", demoMode ? "red" : Number(s.income) >= 0 ? "green" : "red")}${stat("Задолженность", demoMode ? number(s.debt?.count) : money(s.debt?.amount), demoMode ? "сумма скрыта" : `${number(s.debt?.count)} должников`, "!", "amber")}</div>
            ${panel("\u0417\u0430\u044f\u0432\u043a\u0438 \u043d\u0430 \u043e\u043f\u043b\u0430\u0442\u0443", table(["\u041f\u043b\u0430\u0442\u0435\u043b\u044c\u0449\u0438\u043a", "\u0421\u0443\u043c\u043c\u0430", "\u0417\u0430 \u043a\u043e\u0433\u043e", "\u0414\u0430\u0442\u0430", "\u0427\u0435\u043a", "\u0414\u0435\u0439\u0441\u0442\u0432\u0438\u044f"], paymentRows, "\u041d\u0435\u0442 \u043e\u0436\u0438\u0434\u0430\u044e\u0449\u0438\u0445 \u043f\u043b\u0430\u0442\u0451\u0436\u043d\u044b\u0445 \u0437\u0430\u044f\u0432\u043e\u043a"), '<button class="button small secondary" data-route="admin/payments">\u0412\u0441\u0435 \u0437\u0430\u044f\u0432\u043a\u0438 &rarr;</button>')}
            <div class="grid two-col section-gap">${panel("Прогноз по дням оплаты", `<div class="data-list">${days || (demoMode ? '<div class="data-row"><strong>—</strong></div>' : '<div class="empty-state">Нет данных по дням оплаты</div>')}</div>`)}${panel("Ближайший платёж", demoMode ? '<div class="kv-grid"><div class="kv"><span>Дата</span><strong>—</strong></div><div class="kv"><span>Сумма</span><strong>—</strong></div><div class="kv"><span>Плательщики</span><strong>—</strong></div></div>' : s.next_payment ? `<div class="kv-grid"><div class="kv"><span>Дата</span><strong>${fmtDate(s.next_payment.date)}</strong></div><div class="kv"><span>Сумма</span><strong>${money(s.next_payment.amount)}</strong></div><div class="kv"><span>Плательщики</span><strong>${number(s.next_payment.payers)}</strong></div></div>` : '<div class="empty-state">Ближайший платёж не рассчитан</div>')}</div>
            ${panel("Должники", table(["Плательщик", "Долг", "Периодов", "Срок оплаты", ""], debtorRows, "Должников нет"))}`;
    }

    async function pageAudit() {
        const data = await request("/api/admin/audit/events?limit=200");
        const events = data.events || [];
        const rows = events.map((e) => `<div class="event-row"><span class="event-dot"></span><div><strong>${esc(e.action)}</strong><p>${esc(e.subject || "Система")} · ${esc(JSON.stringify(e.changes || {}))}</p></div><time>${fmtDate(e.created_at, true)}</time></div>`).join("");
        workspace.innerHTML = `${settingsTabs("audit")}${pageHeader("Журнал аудита", "История действий администраторов.")}${panel("События", rows || '<div class="empty-state">Событий пока нет</div>')}`;
    }

    async function pageBroadcasts(tab = "send") {
        const tabs = `<div class="subnav"><button class="${tab === "send" ? "active" : ""}" data-route="admin/notifications">Рассылки</button><button class="${tab === "log" ? "active" : ""}" data-route="admin/broadcast-log">Журнал рассылок</button></div>`;
        if (tab === "log") {
            const data = await request("/api/admin/audit/events?limit=250");
            const events = (data.events || []).filter((event) => event.action === "broadcast_sent");
            const rows = events.map((event) => {
                const changes = event.changes || {};
                return `<article class="broadcast-log-row"><div><strong>${esc({ news: "Новости", important: "Важное", maintenance: "Технические работы", ad: "Объявление" }[changes.type] || "Рассылка")}</strong><small>${fmtDate(event.created_at, true)} · ${esc(event.actor || "Администратор")}</small></div><div class="broadcast-log-stats"><span>Доставлено <strong>${number(changes.sent)}</strong></span><span>Ошибок <strong>${number(changes.failed)}</strong></span><span>Получателей <strong>${number(changes.total)}</strong></span></div></article>`;
            }).join("");
            workspace.innerHTML = `${pageHeader("Уведомления", "Рассылки клиентам и история их доставки.")}${tabs}${panel("Журнал рассылок", rows || '<div class="empty-state">Рассылок пока нет</div>')}`;
            return;
        }
        const usersData = await request("/api/admin/users");
        const users = usersData.users || [];
        workspace.innerHTML = `${pageHeader("Уведомления", "Отправка сообщений выбранным клиентам через Telegram.")}${tabs}
            ${panel("Новая рассылка", `<form id="broadcast-form" class="form-grid">
                <label class="form-field"><span class="field-label">Тип сообщения</span><select class="select" name="type"><option value="news">Новости</option><option value="important">Важное</option><option value="maintenance">Технические работы</option><option value="ad">Объявление</option></select></label>
                <label class="form-field"><span class="field-label">Аудитория</span><select class="select" name="audience"><option value="all">Все найденные клиенты (${users.length})</option><option value="active">С выбором вручную — см. список</option></select></label>
                <label class="form-field full"><span class="field-label">Текст сообщения</span><textarea class="textarea" name="text" required maxlength="4096" placeholder="Текст рассылки…"></textarea></label>
                <div class="form-field full"><span class="field-label">Выбрать получателей (по умолчанию все)</span><div class="recipient-list">${users.map((u) => `<label class="checkbox-row"><input type="checkbox" name="user_ids" value="${u.id}" checked> ${esc(u.name || `#${u.id}`)} ${u.username ? `(@${esc(u.username)})` : ""}</label>`).join("")}</div></div>
                <div class="form-field full form-actions"><span class="muted">Перед отправкой проверьте аудиторию и текст.</span><button class="button primary" type="submit">Отправить рассылку</button></div>
            </form>`)}
        `;
    }

    async function pageServers() {
        const [data, status] = await Promise.all([request("/api/admin/panels"), request("/api/admin/status?refresh=0")]);
        const panels = data.panels || [];
        const statusById = new Map((status.panels || []).map((p) => [p.id, p]));
        const loadById = new Map(await Promise.all(panels.map(async (panel) => {
            const history = await request(`/api/admin/panels/${encodeURIComponent(panel.id)}/history?period=1h`).catch(() => ({ samples: [] }));
            const latest = [...(history.samples || [])].reverse().find((sample) => sample.ok && (sample.cpu_pct != null || sample.mem_pct != null));
            return [panel.id, latest || {}];
        })));
        const cards = panels.map((p) => {
            const m = { ...(statusById.get(p.id) || {}), ...(loadById.get(p.id) || {}) };
            return `<article class="server-card" data-open-server="${esc(p.id)}"><div class="server-title"><div><h3>${esc(p.name || p.id)}</h3><p>${esc(p.region || p.provider || "")}</p></div>${badge(p.health_status || (m.ok ? "online" : "unknown"), p.health_status === "green" || m.ok ? "success" : p.health_status === "red" ? "danger" : "warning")}</div><div class="server-metrics"><div class="metric-mini"><span>CPU</span><strong>${m.cpu_pct == null ? "—" : `${number(m.cpu_pct)}%`}</strong></div><div class="metric-mini"><span>RAM</span><strong>${m.mem_pct == null ? "—" : `${number(m.mem_pct)}%`}</strong></div><div class="metric-mini"><span>Клиенты</span><strong>${number(m.online_clients)}</strong></div></div><div class="server-foot"><span>${esc(p.provider || "3x-ui")}</span><span>Обновлено: ${fmtDate(p.last_ok_at, true)}</span></div></article>`;
        }).join("");
        workspace.innerHTML = `${pageHeader("Сервера", "Состояние панелей и реальные доступные метрики. История строится только по сохранённым замерам.", `<button class="button secondary" data-action="sync-inbounds">Синхронизировать inbound</button><button class="button primary" data-action="create-panel">＋ Добавить сервер</button>`)}<div class="server-grid">${cards || '<div class="empty-state">Серверы не настроены</div>'}</div><div id="server-detail" class="section-gap"></div>`;
        state.panels = panels;
    }

    async function openServer(panelId, period = "24h") {
        state.selectedPanelId = panelId;
        const p = (state.panels || []).find((item) => item.id === panelId);
        if (!p) return;
        const [history, inboundData] = await Promise.all([
            request(`/api/admin/panels/${encodeURIComponent(panelId)}/history?period=${encodeURIComponent(period)}`).catch(() => ({ samples: [] })),
            request("/api/admin/panel-inbounds").catch(() => ({ inbounds: [] })),
        ]);
        const samples = history.samples || [];
        const inbounds = (inboundData.inbounds || []).filter((item) => item.panel_id === panelId);
        const inboundRows = inbounds.map((item) => `<tr><td><strong>${esc(item.display_name || `Inbound #${item.external_inbound_id}`)}</strong><small>${esc(item.connection_info || item.protocol || "—")}</small></td><td>${esc(item.port || "—")}</td><td>${badge(item.enabled ? "Включён" : "Отключён", item.enabled ? "success" : "warning")}</td><td>${badge(item.show_in_app ? "Показывается" : "Скрыт", item.show_in_app ? "success" : "neutral")}</td><td><div class="button-row"><button class="button small secondary" data-action="edit-inbound-name" data-id="${item.id}">Название</button><button class="button small secondary" data-action="inbound-visibility" data-id="${item.id}" data-visible="${item.show_in_app ? "1" : "0"}">${item.show_in_app ? "Скрыть" : "Показать"}</button></div></td></tr>`).join("");
        const chart = (label, series) => {
            const values = samples.flatMap((sample) => series.map((item) => sample[item.key])).filter((value) => value !== null && value !== undefined && Number.isFinite(Number(value))).map(Number);
            if (!values.length) return `<div class="chart-box"><h4>${label}</h4><div class="chart-empty">Недостаточно исторических данных</div></div>`;
            const max = Math.max(...values, 1);
            const x = (index) => (index * 600 / Math.max(samples.length - 1, 1)).toFixed(1);
            const y = (value) => (195 - Number(value) / max * 185).toFixed(1);
            const lines = series.map((item, index) => {
                let active = false;
                const path = samples.map((sample, pointIndex) => {
                    const value = sample[item.key];
                    if (value === null || value === undefined || !Number.isFinite(Number(value))) { active = false; return ""; }
                    const command = active ? "L" : "M";
                    active = true;
                    return `${command}${x(pointIndex)} ${y(value)}`;
                }).join("");
                return `<path class="${index ? "out" : "in"}" d="${path}" style="stroke:${item.color}"/>`;
            }).join("");
            const time = (sample) => new Date(sample.sampled_at).toLocaleString("ru-RU", period === "7d" ? { day: "2-digit", month: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
            const marks = [0, 0.25, 0.5, 0.75, 1].map((fraction) => samples.length ? `<span>${time(samples[Math.round(fraction * (samples.length - 1))])}</span>` : "").join("");
            return `<div class="chart-box"><h4>${label}</h4><div class="traffic-legend">${series.map((item, index) => `<span class="${index ? "up" : "down"}">● ${item.label}</span>`).join("")}<small>макс. ${number(max)}</small></div><svg class="traffic" viewBox="0 0 600 200" preserveAspectRatio="none" role="img" aria-label="${label}"><path class="grid-line" d="M0 10H600M0 56H600M0 103H600M0 149H600M0 195H600"/>${lines}</svg><div class="traffic-axis">${marks}</div></div>`;
        };
        const target = $("#server-detail");
        target.innerHTML = `<div class="panel"><div class="panel-header"><div><h3>${esc(p.name || p.id)}</h3></div><div class="button-row"><button class="server-settings-button" type="button" data-action="panel-settings" data-id="${esc(p.id)}" aria-label="Настройки сервера" title="Настройки сервера"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 8.2a3.8 3.8 0 1 0 0 7.6 3.8 3.8 0 0 0 0-7.6Z"/><path d="m19.4 13.5 1.1.9-1.6 2.8-1.4-.5a7.8 7.8 0 0 1-1.6.9l-.3 1.5h-3.2l-.3-1.5a7.8 7.8 0 0 1-1.6-.9l-1.4.5-1.6-2.8 1.1-.9a7.5 7.5 0 0 1 0-1.9l-1.1-.9L7.1 8l1.4.5a7.8 7.8 0 0 1 1.6-.9l.3-1.5h3.2l.3 1.5a7.8 7.8 0 0 1 1.6.9l1.4-.5 1.6 2.8-1.1.9a7.5 7.5 0 0 1 0 1.8Z"/></svg></button><button class="server-icon-button" type="button" data-action="sync-panel-inbounds" data-id="${esc(p.id)}" aria-label="Sync inbounds" title="Sync inbounds"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.5 9A7 7 0 0 1 18 6l2 2M4 16l2 2a7 7 0 0 0 12.5-3"/></svg></button><button class="button small ghost" data-action="close-server">Закрыть</button></div></div><div class="kv-grid"><div class="kv"><span>Состояние</span><strong>${badge(p.health_status || "—")}</strong></div><div class="kv"><span>Последняя проверка</span><strong>${fmtDate(p.last_ok_at, true)}</strong></div><div class="kv"><span>Провайдер</span><strong>${esc(p.provider || "—")}</strong></div></div><div class="server-history-toolbar section-gap"><span class="server-history-label">Период</span><div class="server-history-options"><button class="history-range-button ${period === "1h" ? "active" : ""}" data-history-period="1h" data-panel-id="${esc(p.id)}">1 час</button><button class="history-range-button ${period === "24h" ? "active" : ""}" data-history-period="24h" data-panel-id="${esc(p.id)}">24 часа</button><button class="history-range-button ${period === "7d" ? "active" : ""}" data-history-period="7d" data-panel-id="${esc(p.id)}">7 дней</button></div></div><div class="chart-grid section-gap">${chart("CPU %", [{ key: "cpu_pct", label: "CPU", color: "#a78bfa" }])}${chart("RAM %", [{ key: "mem_pct", label: "RAM", color: "#63c7b2" }])}${chart("Сеть · исходный netIO", [{ key: "net_up_bps", label: "Вход", color: "#63c7b2" }, { key: "net_down_bps", label: "Выход", color: "#a78bfa" }])}${chart("Онлайн-клиенты", [{ key: "online_clients", label: "Клиенты", color: "#8bb7fa" }])}</div>${panel("Inbound этой панели", table(["Inbound", "Порт", "Состояние", "В приложении", "Действия"], inboundRows, "Inbound пока не синхронизированы"))}</div>`;
        target.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    function settingsTabs(active) {
        return `<div class="settings-tabs" role="tablist" aria-label="Разделы настроек"><button type="button" class="${active === "general" ? "active" : ""}" data-settings-tab="general" role="tab" aria-selected="${active === "general"}">Общие</button><button type="button" class="${active === "finance" ? "active" : ""}" data-settings-tab="finance" role="tab" aria-selected="${active === "finance"}">Финансы</button><button type="button" class="${active === "demo" ? "active" : ""}" data-settings-tab="demo" role="tab" aria-selected="${active === "demo"}">Демо-режим</button><button type="button" class="${active === "audit" ? "active" : ""}" data-settings-tab="audit" role="tab" aria-selected="${active === "audit"}">Журнал аудита</button><button type="button" class="${active === "version" ? "active" : ""}" data-settings-tab="version" role="tab" aria-selected="${active === "version"}">Версия</button></div>`;
    }

    async function pageSettings(tab = state.settingsTab || "general") {
        state.settingsTab = tab;
        if (tab === "version") {
            await pageVersionSettings();
            return;
        }
        if (tab === "audit") {
            await pageAudit();
            return;
        }
        if (tab === "demo") {
            workspace.innerHTML = `${settingsTabs("demo")}${pageHeader("Демо-режим", "Скрывает личные и финансовые данные в текущей сессии.")}${panel("Защита данных на демонстрации", `<div class="demo-mode-card"><div class="demo-mode-icon">◉</div><div class="demo-mode-copy"><strong>${demoMode ? "Демо-режим включён" : "Демо-режим выключен"}</strong><p>${demoMode ? "Идентификаторы клиентов и финансовые суммы скрыты." : "Включите режим перед демонстрацией экрана или панели."}</p></div><button type="button" class="demo-mode-toggle ${demoMode ? "is-on" : ""}" data-action="toggle-demo-mode" aria-pressed="${demoMode}"><span></span>${demoMode ? "Выключить" : "Включить"}</button></div><div class="notice mt-12">Настройка действует до закрытия вкладки и автоматически применяется к списку пользователей, главной панели, финансам и платёжным заявкам.</div>`)}`;
            return;
        }
        if (tab === "finance") {
            const data = await request("/api/admin/finance/summary");
            const expenses = data.summary?.expenses ?? 0;
            workspace.innerHTML = `${settingsTabs("finance")}${pageHeader("Финансы", "Настройка регулярных расходов для финансового прогноза.")}${panel("Регулярные расходы", `<form id="expenses-form" class="form-grid"><label class="form-field"><span class="field-label">Расходы в месяц</span><input class="field" name="amount" type="number" min="0" step="0.01" value="${demoMode ? "" : esc(expenses)}" placeholder="${demoMode ? "Скрыто демо-режимом" : ""}" ${demoMode ? "disabled" : "required"}></label><div class="form-field form-actions"><button class="button primary" type="submit" ${demoMode ? "disabled" : ""}>Сохранить</button></div></form>`)}`;
            return;
        }
        const [subscription, session] = await Promise.all([
            request("/api/admin/subscription-settings").catch(() => ({})),
            publicRequest("/api/web/session"),
        ]);
        workspace.innerHTML = `${settingsTabs("general")}${pageHeader("Настройки", "Общие параметры и интеграции. Секреты не отображаются и не выдаются в браузер.")}<div class="grid two-col">
                ${panel("Поддержка и описание подписки", `<form id="settings-form" class="form-grid"><label class="form-field full"><span class="field-label">Ссылка на поддержку</span><input class="field" name="support_url" value="${esc(subscription.support_url || "")}" placeholder="https://t.me/..."></label><label class="form-field full"><span class="field-label">Описание мульти-подписки</span><textarea class="textarea" name="description">${esc(subscription.description || "")}</textarea></label><div class="form-field full form-actions"><button class="button primary" type="submit">Сохранить</button></div></form>`)}
                ${panel("Интеграции", `<div class="data-list"><div class="data-row"><div><strong>Telegram Login · OpenID Connect</strong><small>Проверка состояния интеграции по текущей веб-сессии</small></div>${badge(session.telegram_login ? "Настроен" : "Не настроен", session.telegram_login ? "success" : "warning")}</div><div class="data-row"><div><strong>Время последней сессии</strong><small>Авторизация администратора</small></div><div class="data-row-value">${fmtDate(new Date(), true)}</div></div><div class="data-row"><div><strong>Многофакторная защита</strong><small>Обязательная проверка для веб-админки</small></div>${badge(session.mfa?.passed ? "Подтверждена" : "Не подтверждена", session.mfa?.passed ? "success" : "danger")}</div></div>`)}
            </div>`;
    }

    async function pageSecurity() {
        const security = await publicRequest("/api/web/admin/passkeys");
        const passkeys = security.passkeys || [];
        const name = state.session?.user?.name || "Администратор";
        const keyRows = passkeys.map((key) => `<article class="security-key"><div class="security-key-icon">⌘</div><div class="security-key-info"><strong>${esc(key.name || "Passkey")}</strong><small>Добавлен ${fmtDate(key.created_at, true)}${key.last_used_at ? ` · использован ${fmtDate(key.last_used_at, true)}` : ""}</small><small>${key.backed_up ? "Синхронизируется между устройствами" : "Сохранён на устройстве"}${key.device_type ? ` · ${esc(key.device_type)}` : ""}</small></div><button class="button small danger" data-action="delete-passkey" data-id="${Number(key.id)}">Удалить</button></article>`).join("");
        workspace.innerHTML = `${pageHeader("Безопасность", "Защитите вход в админку ключами доступа и кодом из приложения.", '<button class="button ghost" data-action="security-back">← Настройки</button>')}<div class="security-intro"><div class="security-intro-mark">✦</div><div><strong>${esc(name)}</strong><p>Параметры входа и многофакторной проверки для вашей учётной записи.</p></div><span class="security-status ${security.totp_enabled || passkeys.length ? "is-protected" : ""}"><i></i>${security.totp_enabled || passkeys.length ? "Защита включена" : "Нужно настроить"}</span></div><div class="grid two-col security-grid">${panel("Ключи доступа · Passkey", `<p class="security-description">Входите с помощью Windows Hello, Touch ID, Face ID или аппаратного ключа. Секретный ключ остаётся у вас.</p><div class="security-key-list">${keyRows || '<div class="security-empty"><span>⌘</span><strong>Passkey ещё нет</strong><small>Добавьте ключ, чтобы входить без пароля и кодов.</small></div>'}</div><div class="security-add"><label class="form-field"><span class="field-label">Название ключа</span><input class="field" id="security-passkey-name" maxlength="120" value="Этот компьютер" placeholder="Например, ноутбук"></label><button class="button primary" data-action="register-security-passkey">＋ Добавить Passkey</button></div>`) }${panel("Приложение-аутентификатор · 2FA", `<div class="security-factor-head"><div class="security-factor-icon">◉</div><div><strong>Одноразовые коды</strong><small>Google Authenticator, 1Password, Aegis и другие приложения</small></div>${badge(security.totp_enabled ? "Включено" : "Не настроено", security.totp_enabled ? "success" : "warning")}</div><p class="security-description">При входе потребуется шестизначный код из приложения. Это дополнительный способ проверки и резерв для Passkey.</p>${security.totp_enabled ? '<div class="notice">2FA по коду включена для этой учётной записи.</div>' : '<button class="button primary" data-action="security-totp-setup">Настроить 2FA</button>'}<div class="security-note"><span>ⓘ</span><span>Перед удалением последнего ключа добавьте другой способ входа. Защита не даст случайно заблокировать доступ.</span></div>`)}</div>`;
    }

    async function startSecurityTotpSetup() {
        const data = await publicRequest("/api/web/mfa/setup", "POST", {});
        showModal("Настройка 2FA", `<div class="totp-setup"><div class="notice">Добавьте этот ключ в приложение-аутентификатор. После этого введите текущий код для подтверждения.</div><label class="field-label mt-16">Секрет для ручного ввода</label><div class="copy-value"><code id="mfa-secret">${esc(data.secret)}</code><button class="button small secondary" data-action="copy-secret">Копировать</button></div><label class="field-label mt-16">URI для приложения</label><code class="mono uri-code">${esc(data.uri)}</code><form id="security-totp-form" class="auth-form"><label class="form-field"><span class="field-label">Код из приложения</span><input class="field mono" name="code" inputmode="numeric" autocomplete="one-time-code" minlength="6" maxlength="8" required placeholder="000000"></label><button class="button primary" type="submit">Подтвердить и включить 2FA</button><p class="auth-error" id="security-totp-error"></p></form></div>`);
    }

    function renderVersionWait(stage = "working") {
        state.updateWaiting = true;
        const overlay = $("#update-overlay");
        if (!overlay) return;
        overlay.hidden = false;
        overlay.classList.toggle("is-success", stage === "success");
        overlay.innerHTML = stage === "success"
            ? `<div class="update-scene update-success"><div class="success-orbit"><span class="success-check">✓</span></div><div class="eyebrow">LUMICA · UPDATED</div><h2>Обновление завершено</h2><p>Сервер запущен. Возвращаем вас в админку…</p><div class="success-sparkles"><i></i><i></i><i></i><i></i><i></i><i></i></div></div>`
            : `<div class="update-scene"><div class="update-emblem"><span class="update-ring"></span><span class="update-ring ring-two"></span><span class="update-core">L</span></div><div class="eyebrow">LUMICA · SYSTEM UPDATE</div><h2>Происходит обновление</h2><p id="update-wait-status">Применяем новую версию. Пожалуйста, подождите…</p><div class="update-progress"><i></i></div><small>Панель вернётся автоматически после перезапуска</small></div>`;
    }
    async function pageVersionSettings() {
        if (state.updateWaiting) {
            renderVersionWait();
            return;
        }
        workspace.innerHTML = `${settingsTabs("version")}${pageHeader("Версия Lumica", "Проверка установленной версии и обновление сервера.")}<section class="panel"><div class="empty-state"><span class="spinner"></span> Проверяем доступную версию…</div></section>`;
        try {
            const response = await request("/api/update/status");
            const data = response.data || {};
            const canUpdate = !data.network_error && !data.dirty && !data.up_to_date && Boolean(data.local_sha && data.remote_sha);
            const stateLabel = data.network_error ? "Нет связи с репозиторием" : data.dirty ? "Есть локальные изменения" : data.up_to_date ? "Установлена последняя версия" : canUpdate ? "Доступно обновление" : "Статус не определён";
            const tone = data.network_error || data.dirty ? "warning" : data.up_to_date ? "success" : canUpdate ? "success" : "neutral";
            const last = data.last_result;
            workspace.innerHTML = `${settingsTabs("version")}${pageHeader("Версия Lumica", "Проверка установленной версии и обновление сервера.")}<div class="grid two-col">${panel("Установленная версия", `<div class="version-state">${badge(stateLabel, tone)}</div><div class="data-list"><div class="data-row"><div><strong>Сейчас</strong></div><div class="data-row-value">${esc(data.local_version || "Неизвестно")}</div></div><div class="data-row"><div><strong>Доступна</strong>${data.remote_subject ? `<small>${esc(data.remote_subject)}</small>` : ""}</div><div class="data-row-value">${esc(data.remote_version || "Не удалось определить")}</div></div><div class="data-row"><div><strong>Ветка</strong></div><div class="data-row-value">${esc(data.branch || "—")}</div></div></div>${data.dirty ? '<div class="notice warning mt-12">Обновление недоступно: в отслеживаемых файлах есть локальные изменения. Сначала сохраните их.</div>' : ""}${data.network_error ? `<div class="notice warning mt-12">${esc(data.message || "Не удалось проверить репозиторий.")}</div>` : ""}<div class="button-row mt-16"><button class="button primary" data-action="start-update" ${canUpdate ? "" : "disabled"}>Обновить сервер</button><button class="button secondary" data-action="check-version">Проверить ещё раз</button></div>`) }${panel("Последнее обновление", last ? `<div class="notice ${last.success ? "" : "warning"}">${esc(last.message || "Результат обновления сохранён.")}</div><p class="muted mt-12">${fmtDate(last.finished_at, true)}</p>` : '<div class="empty-state">Истории обновлений пока нет.</div>')}</div>`;
        } catch (error) {
            workspace.innerHTML = `${settingsTabs("version")}${pageHeader("Версия Lumica", "Проверка установленной версии и обновление сервера.")}<section class="panel"><div class="notice warning">${esc(error.message || "Не удалось проверить версию.")}</div><button class="button secondary mt-12" data-action="check-version">Повторить проверку</button></section>`;
        }
    }

    async function waitForUpdate(startSha) {
        const startedAt = Date.now();
        while (state.updateWaiting) {
            await new Promise((resolve) => window.setTimeout(resolve, 3000));
            if (!state.updateWaiting) return;
            try {
                const response = await request("/api/update/status");
                const current = response.data || {};
                const finishedAt = Date.parse(current.last_result?.finished_at || "");
                if (current.last_result?.success === false && finishedAt >= state.updateStartedAt) {
                    state.updateWaiting = false;
                    $("#update-overlay").hidden = true;
                    await pageVersionSettings();
                    toast(current.last_result.message || "Обновление не завершилось", "error");
                    return;
                }
                if (current.local_sha && current.local_sha !== startSha && current.up_to_date) {
                    renderVersionWait("success");
                    state.updateWaiting = false;
                    window.setTimeout(() => window.location.reload(), 1800);
                    return;
                }
                const waitStatus = $("#update-wait-status");
                if (waitStatus) waitStatus.textContent = Date.now() - startedAt > 180000
                    ? "Обновление ещё выполняется. Продолжаем проверять сервер…"
                    : "Ожидаем завершения обновления и перезапуска…";
            } catch (_) {
                const waitStatus = $("#update-wait-status");
                if (waitStatus) waitStatus.textContent = "Сервер перезапускается. Подключимся снова автоматически…";
            }
        }
    }

    function returnToAdmin() {
        const url = new URL("/admin", window.location.origin);
        url.hash = "/admin/overview";
        window.location.replace(url.href);
    }

    async function startVersionUpdate() {
        const status = await request("/api/update/status");
        const data = status.data || {};
        if (data.network_error || data.dirty || data.up_to_date || !data.local_sha || !data.remote_sha) {
            await pageVersionSettings();
            return;
        }
        state.pendingUpdateSha = data.local_sha;
        showModal(
            "Подтвердите обновление",
            `<div class="update-confirm"><span class="update-confirm-icon">↻</span><p>Установить обновление Lumica?</p><div class="update-version-pair"><div><small>Текущая версия</small><strong>${esc(data.local_version || "Неизвестно")}</strong></div><span>→</span><div><small>Новая версия</small><strong>${esc(data.remote_version || data.remote_sha.slice(0, 8))}</strong></div></div><div class="notice mt-12">Сервер перезапустится автоматически. Обычно это занимает меньше минуты.</div></div>`,
            '<button class="button secondary" data-action="close-modal">Отмена</button><button class="button primary" data-action="confirm-update">Обновить Lumica</button>',
        );
    }

    async function performVersionUpdate() {
        const startSha = state.pendingUpdateSha;
        state.pendingUpdateSha = null;
        state.updateStartedAt = Date.now();
        modalRoot.innerHTML = "";
        renderVersionWait("working");
        try {
            const result = await request("/api/update", { method: "POST", body: {} });
            if (!result.data?.started && !result.data?.success) {
                state.updateWaiting = false;
                $("#update-overlay").hidden = true;
                toast(result.data?.message || "Не удалось запустить обновление", "error");
                await pageVersionSettings();
                return;
            }
        } catch (error) {
            if (error.message && !/fetch|network|failed|load/i.test(error.message)) {
                state.updateWaiting = false;
                $("#update-overlay").hidden = true;
                await pageVersionSettings();
                toast(error.message, "error");
                return;
            }
        }
        waitForUpdate(startSha);
    }
    function showModal(title, body, actions = "") {
        modalRoot.innerHTML = `<div class="modal-backdrop" data-action="modal-backdrop"><div class="modal" role="dialog" aria-modal="true"><div class="modal-header"><h3>${title}</h3><button class="close-button" data-action="close-modal" aria-label="Закрыть">×</button></div>${body}${actions ? `<div class="form-actions">${actions}</div>` : ""}</div></div>`;
    }

    async function handleAction(action, element) {
        const id = Number(element.dataset.id || element.dataset.userId || 0);
        const resourceId = element.dataset.id || element.dataset.userId || "";
        if (action === "refresh") await renderRoute();
        else if (action === "security-back") {
            state.route = "settings"; state.settingsTab = "general"; location.hash = "/settings"; await renderRoute();
        }
        else if (action === "register-security-passkey") {
            element.disabled = true;
            try {
                await registerPasskey($("#security-passkey-name")?.value || "Этот компьютер");
                toast("Passkey добавлен"); await pageSecurity();
            } finally { element.disabled = false; }
        }
        else if (action === "security-totp-setup") await startSecurityTotpSetup();
        else if (action === "toggle-demo-mode") {
            demoMode = !demoMode;
            try { sessionStorage.setItem(DEMO_MODE_KEY, demoMode ? "1" : "0"); } catch (_) { /* хранилище недоступно */ }
            toast(demoMode ? "Демо-режим включён" : "Демо-режим выключен");
            if (state.route === "settings") await pageSettings("demo");
            else await renderRoute();
        }
        else if (action === "check-version") await pageVersionSettings();
        else if (action === "start-update") await startVersionUpdate();
        else if (action === "confirm-update") await performVersionUpdate();
        else if (action === "return-admin") returnToAdmin();
        else if (action === "reload") await loadSession();
        else if (action === "logout") {
            try { await publicRequest("/api/web/logout", "POST", {}); } catch (_) { /* cookie may already be gone */ }
            state.session = null; state.csrf = ""; await loadSession();
        } else if (action === "users-search") await pageUsers($("#users-filter")?.value || "");
        else if (action === "users-reset") { state.userFilters = { status: "", type: "", online: false }; await pageUsers($("#users-filter")?.value || ""); }
        else if (action === "toggle-applications-visibility") {
            applicationsHidden = !applicationsHidden;
            try { localStorage.setItem(APPLICATIONS_HIDDEN_KEY, applicationsHidden ? "1" : "0"); } catch (_) { /* хранилище недоступно */ }
            await pageApplications();
        } else if (action === "edit-user-identity") {
            const user = state.user?.user || {};
            showModal("Изменить идентификацию", `<form id="user-identity-form" class="form-grid"><label class="form-field full"><span class="field-label">Отображаемое имя</span><input class="field" name="name" value="${esc(user.name || "")}"></label><label class="form-field"><span class="field-label">Username</span><input class="field" name="username" value="${esc(user.username || "")}" placeholder="без @"></label><label class="form-field"><span class="field-label">Telegram ID</span><input class="field mono" name="telegram_id" value="${esc(user.telegram_id || "")}"></label></form>`, '<button class="button secondary" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit" form="user-identity-form">Сохранить</button>');
        } else if (action === "edit-user-type") {
            const user = state.user?.user || {};
            const groupsData = await request("/api/groups");
            const groups = (groupsData.data || []).filter((group) => Number(group.admin_user_id) !== Number(user.id));
            const groupOptions = groups.map((group) => `<option value="${esc(group.id)}" ${Number(group.id) === Number(user.group_id) ? "selected" : ""}>${esc(group.name || `Семья #${group.id}`)}</option>`).join("");
            const currentType = user.subscription_type || (user.group_id ? (state.user?.group?.is_admin ? "family_admin" : "family_member") : "personal");
            showModal("Тип подписки", `<form id="user-type-form" class="form-grid"><label class="form-field full"><span class="field-label">Тип клиента</span><select class="select" name="subscription_type"><option value="personal" ${currentType === "personal" ? "selected" : ""}>Личная</option><option value="family_admin" ${currentType === "family_admin" ? "selected" : ""}>Администратор семьи</option><option value="family_member" ${currentType === "family_member" ? "selected" : ""}>Член семьи</option></select></label><label class="form-field full" id="user-type-group-field" ${currentType === "family_member" ? "" : "hidden"}><span class="field-label">Семья</span><select class="select" name="group_id" ${currentType === "family_member" ? "required" : ""}>${groupOptions || '<option value="">Нет доступных семей</option>'}</select></label></form>`, '<button class="button secondary" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit" form="user-type-form">Сохранить</button>');
        }
        else if (action === "edit-subscription-renewal") {
            const sub = state.user?.subscription || {};
            showModal("Изменить срок подписки", `<form id="user-renewal-form" class="form-grid"><fieldset class="renew-mode full"><legend class="field-label">Продлить</legend><label class="renew-mode-option"><input type="radio" name="renew_mode" value="until" checked><span>До даты</span></label><label class="renew-mode-option"><input type="radio" name="renew_mode" value="duration"><span>На срок</span></label></fieldset><label class="form-field" data-renew-field="until"><span class="field-label">Новая дата окончания</span><input class="field" type="date" name="access_until" value="${esc((sub.access_until || "").slice(0, 10))}"></label><label class="form-field" data-renew-field="duration" hidden><span class="field-label">Продлить на</span><select class="select" name="extend_months"><option value="1">1 месяц</option><option value="2">2 месяца</option><option value="3">3 месяца</option><option value="6">6 месяцев</option><option value="12">12 месяцев</option></select></label></form>`, '<button class="button secondary" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit" form="user-renewal-form">Сохранить</button>');
        } else if (action === "edit-subscription-settings") {
            const sub = state.user?.subscription || {};
            showModal("Параметры подписки", `<form id="user-subscription-settings-form" class="form-grid"><label class="form-field"><span class="field-label">Статус</span><select class="select" name="status"><option value="active" ${sub.status === "active" ? "selected" : ""}>Активна</option><option value="expired" ${sub.status === "expired" ? "selected" : ""}>Истекла</option><option value="paused" ${sub.status === "paused" ? "selected" : ""}>Приостановлена</option><option value="canceled" ${sub.status === "canceled" ? "selected" : ""}>Отменена</option><option value="inactive" ${sub.status === "inactive" ? "selected" : ""}>Неактивна</option><option value="lifetime" ${sub.status === "lifetime" ? "selected" : ""}>Бессрочная</option></select></label><label class="form-field"><span class="field-label">Стоимость, ₽</span><input class="field" type="number" min="0" step="0.01" name="price_amount" value="${esc(sub.price_amount || "0")}"></label><label class="form-field"><span class="field-label">День оплаты</span><input class="field" type="number" min="1" max="31" name="billing_day" value="${esc(sub.billing_day || "")}"></label><label class="form-field"><span class="field-label">Реквизиты / комментарий</span><input class="field" name="billing_details" value="${esc(sub.billing_details || "")}"></label><label class="form-field full"><span class="field-label">Заметки</span><textarea class="textarea" name="notes">${esc(sub.notes || "")}</textarea></label></form>`, '<button class="button secondary" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit" form="user-subscription-settings-form">Сохранить</button>');
        }
        else if (action === "toggle-freeze") {
            const frozen = element.dataset.frozen !== "1";
            if (!confirm(frozen ? "Заморозить подписку и связанные подключения?" : "Разморозить подписку и связанные подключения?")) return;
            const result = await request(`/api/admin/users/${id}/freeze`, { method: "POST", body: { frozen } });
            toast(result.ok === false ? "Операция выполнена частично" : (frozen ? "Пользователь заморожен" : "Пользователь разморожен"));
            await pageUserDetail(id);
        } else if (action === "manual-extend") {
            if (!confirm("Продлить подписку пользователя на один месяц? Повторное продление не должно выполняться без подтверждения.")) return;
            await request(`/api/admin/users/${id}/manual-extend`, { method: "POST", body: { confirmed: true, months: 1 } });
            toast("Подписка продлена на месяц"); await pageUserDetail(id);
        } else if (action === "approve-application") {
            const message = prompt("Дополнительное сообщение пользователю (необязательно):", "");
            if (message === null) return;
            await request(`/api/admin/applications/${id}/approve`, { method: "POST", body: { message } });
            toast("Заявка одобрена"); await pageApplications();
        } else if (action === "reject-application") {
            const reason = prompt("Причина отклонения:", ""); if (reason === null) return;
            await request(`/api/admin/applications/${id}/reject`, { method: "POST", body: { reason } });
            toast("Заявка отклонена"); await pageApplications();
        } else if (action === "confirm-payment") {
            if (!confirm("Подтвердить поступление оплаты? Это изменит статус платёжной заявки.")) return;
            await request(`/api/admin/payment-requests/${id}/confirm`, { method: "POST", body: {} });
            toast("Оплата подтверждена"); await pagePayments();
        } else if (action === "reject-payment") {
            if (!confirm("Отклонить эту платёжную заявку? Пользователь получит уведомление.")) return;
            await request(`/api/admin/payment-requests/${id}/reject`, { method: "POST", body: {} });
            toast("Платёж отклонён"); await pagePayments();
        } else if (action === "extend-payment") {
            if (!confirm("Продлить связанные подписки на месяц?")) return;
            await request(`/api/admin/payment-requests/${id}/extend`, { method: "POST", body: {} });
            toast("Связанные подписки продлены"); await pagePayments();
        } else if (action === "skip-payment") {
            if (!confirm("Отметить заявку как пропущенную без продления?")) return;
            await request(`/api/admin/payment-requests/${id}/skip`, { method: "POST", body: {} });
            toast("Заявка пропущена"); await pagePayments();
        } else if (action === "receipt") {
            const response = await request(`/api/admin/payment-requests/${id}/receipt`, { raw: true });
            const blob = await response.blob();
            const url = URL.createObjectURL(blob);
            const type = blob.type.startsWith("image/") ? "image" : "document";
            showModal(`Чек · заявка #${id}`, type === "image" ? `<img src="${url}" alt="Чек" class="receipt-image">` : `<div class="notice">Вложение получено из Telegram. Откройте его в отдельной вкладке.</div><a class="button primary mt-12" href="${url}" target="_blank" rel="noopener">Открыть документ</a>`);
            const observer = new MutationObserver(() => { if (!modalRoot.firstChild) { URL.revokeObjectURL(url); observer.disconnect(); } }); observer.observe(modalRoot, { childList: true });
        } else if (action === "create-user") {
            showModal("Добавить пользователя", `<form id="new-user-form" class="form-grid"><label class="form-field"><span class="field-label">Имя</span><input class="field" name="name" placeholder="Имя пользователя"></label><label class="form-field"><span class="field-label">Username Telegram</span><input class="field" name="username" placeholder="@username"></label><label class="form-field"><span class="field-label">Telegram ID (если известен)</span><input class="field" name="telegram_id" inputmode="numeric"></label><label class="form-field"><span class="field-label">Телефон (если username неизвестен)</span><input class="field" name="phone" type="tel" autocomplete="tel"></label><input type="hidden" name="role" value="user"><label class="form-field"><span class="field-label">Тип подписки</span><select class="select" name="subscription_type"><option value="personal">Личная</option><option value="family_admin">Администратор группы</option><option value="family_member">Участник группы</option></select></label><label class="form-field"><span class="field-label">Стоимость, ₽</span><input class="field" name="price_amount" type="number" min="0" step="0.01"></label><label class="form-field"><span class="field-label">Дата окончания</span><input class="field" name="access_until" type="date"></label><label class="form-field"><span class="field-label">День оплаты</span><input class="field" name="billing_day" type="number" min="1" max="31"></label><label class="form-field"><span class="field-label">ID группы (для участника)</span><input class="field" name="group_id" type="number" min="1"></label><label class="form-field full"><span class="checkbox-row"><input type="checkbox" name="allow_placeholder" value="1"> Разрешить временную запись без username / телефона</span></label><div class="form-field full form-actions"><button class="button primary" type="submit">Создать пользователя</button></div></form>`);
        } else if (action === "create-panel") {
            showModal("Добавить сервер", `<form id="panel-create-form" class="form-grid"><label class="form-field"><span class="field-label">Название</span><input class="field" name="name" required placeholder="Lumica PL-1"></label><label class="form-field"><span class="field-label">Регион (2 буквы)</span><input class="field" name="region" required minlength="2" maxlength="2" placeholder="pl"></label><label class="form-field"><span class="field-label">Провайдер</span><select class="select" name="provider"><option value="3xui">3x-ui</option><option value="marzban">Marzban</option></select></label><label class="form-field"><span class="field-label">Адрес панели</span><input class="field" name="base_url" type="url" required placeholder="https://host:2053"></label><label class="form-field"><span class="field-label">Тип авторизации</span><select class="select" name="auth_type"><option value="login_password">Логин и пароль</option><option value="api_token">API token</option></select></label><label class="form-field"><span class="field-label">Логин</span><input class="field" name="username" autocomplete="off"></label><label class="form-field"><span class="field-label">Пароль</span><input class="field" name="password" type="password" autocomplete="new-password"></label><label class="form-field"><span class="field-label">API token (если выбран)</span><input class="field" name="token" type="password" autocomplete="off"></label><label class="form-field"><span class="field-label">Заголовок token</span><input class="field" name="token_header" value="Authorization"></label><label class="form-field"><span class="field-label">Префикс token</span><input class="field" name="token_prefix" value="Bearer"></label><div class="form-field full form-actions"><button class="button primary" type="submit">Проверить и добавить</button></div></form>`);
        } else if (action === "add-user-subscription") {
            const userId = Number(resourceId);
            const [clientData, bindingData] = await Promise.all([
                request("/api/admin/panel-clients"),
                request(`/api/admin/users/${userId}/bindings`).catch(() => ({ bindings: [] })),
            ]);
            const owned = new Set((bindingData.bindings || []).map((binding) => `${binding.panel_id || ""}::${String(binding.identifier || binding.email || "").toLowerCase()}`));
            const choices = (clientData.clients || []).filter((client) => !client.bound && !owned.has(`${client.panel_id || ""}::${String(client.email || "").toLowerCase()}`));
            if (!choices.length) {
                toast("Нет свободных подключений на панелях", "error");
                return;
            }
            state.pendingPanelClientChoices = choices;
            const options = choices.map((client, index) => `<option value="${index}">${esc(client.email || client.comment || "Клиент")} · ${esc(client.panel_name || client.panel_id || "Панель")}</option>`).join("");
            showModal("Добавить подключение", `<form id="user-add-subscription-form" class="form-grid"><input type="hidden" name="user_id" value="${userId}"><label class="form-field full"><span class="field-label">Клиент панели</span><select class="select" name="client_index" required>${options}</select></label><p class="muted">Выберите существующее подключение, чтобы привязать его к этому пользователю.</p></form>`, '<button class="button secondary" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit" form="user-add-subscription-form">Добавить</button>');
        } else if (action === "panel-settings") {
            const panel = (state.panels || []).find((item) => item.id === resourceId);
            if (!panel) return;
            showModal("Настройки сервера", `<div class="server-settings-menu"><button class="button secondary" data-action="edit-panel" data-id="${esc(resourceId)}">Изменить параметры</button><button class="button secondary" data-action="rotate-panel-secret" data-id="${esc(resourceId)}">Сменить доступ</button><button class="button secondary" data-action="toggle-panel-active" data-id="${esc(resourceId)}" data-active="${panel.is_active ? "1" : "0"}">${panel.is_active ? "Отключить сервер" : "Включить сервер"}</button><button class="button danger" data-action="delete-panel" data-id="${esc(resourceId)}">Удалить сервер</button></div>`);
        } else if (action === "edit-inbound-name") {
            const data = await request("/api/admin/panel-inbounds");
            const inbound = (data.inbounds || []).find((item) => Number(item.id) === id);
            if (!inbound) return;
            showModal("Название inbound", `<form id="inbound-name-form" class="form-grid"><input type="hidden" name="inbound_id" value="${id}"><label class="form-field full"><span class="field-label">Дружелюбное название</span><input class="field" name="display_name" maxlength="64" value="${esc(inbound.display_name || "")}" placeholder="vless xhttp reality"></label><small class="muted">Название показывается отдельно от типа подключения.</small></form>`, '<button class="button secondary" type="button" data-action="close-modal">Отмена</button><button class="button primary" type="submit" form="inbound-name-form">Сохранить</button>');
        } else if (action === "edit-panel") {
            const p = (state.panels || []).find((item) => item.id === resourceId);
            if (!p) throw new Error("Сервер не найден");
            showModal("Настройки сервера", `<form id="panel-edit-form" class="form-grid"><input type="hidden" name="panel_id" value="${esc(p.id)}"><label class="form-field"><span class="field-label">Название</span><input class="field" name="name" value="${esc(p.name || "")}" required></label><label class="form-field"><span class="field-label">Регион</span><input class="field" name="region" value="${esc(p.region || "")}" maxlength="16"></label><label class="form-field"><span class="field-label">Провайдер</span><select class="select" name="provider"><option value="3xui" ${p.provider === "3xui" ? "selected" : ""}>3x-ui</option><option value="marzban" ${p.provider === "marzban" ? "selected" : ""}>Marzban</option></select></label><label class="form-field"><span class="field-label">Адрес панели</span><input class="field" name="base_url" type="url" value="${esc(p.base_url || "")}" required></label><div class="form-field full form-actions"><button class="button primary" type="submit">Сохранить</button></div></form>`);
        } else if (action === "rotate-panel-secret") {
            showModal("Изменить доступ к панели", `<form id="panel-secret-form" class="form-grid"><input type="hidden" name="panel_id" value="${esc(resourceId)}"><label class="form-field"><span class="field-label">Тип авторизации</span><select class="select" name="auth_type"><option value="login_password">Логин и пароль</option><option value="api_token">API token</option></select></label><label class="form-field"><span class="field-label">Логин</span><input class="field" name="username" autocomplete="off"></label><label class="form-field"><span class="field-label">Пароль</span><input class="field" name="password" type="password" autocomplete="new-password"></label><label class="form-field"><span class="field-label">API token</span><input class="field" name="token" type="password" autocomplete="off"></label><label class="form-field"><span class="field-label">Заголовок token</span><input class="field" name="token_header" value="Authorization"></label><label class="form-field"><span class="field-label">Префикс token</span><input class="field" name="token_prefix" value="Bearer"></label><div class="form-field full form-actions"><button class="button primary" type="submit">Заменить реквизиты</button></div></form>`);
        } else if (action === "toggle-panel-active") {
            const isActive = element.dataset.active !== "1";
            if (!confirm(isActive ? "Включить эту панель?" : "Отключить эту панель? Она перестанет участвовать в распределении.")) return;
            await request(`/api/admin/panels/${encodeURIComponent(resourceId)}/activate`, { method: "POST", body: { is_active: isActive } });
            toast(isActive ? "Панель включена" : "Панель отключена"); await pageServers();
        } else if (action === "delete-panel") {
            if (!confirm("Удалить сервер и его конфигурацию? Это действие может повлиять на связанные inbound и подключения.")) return;
            await request(`/api/admin/panels/${encodeURIComponent(resourceId)}/delete`, { method: "POST", body: {} });
            toast("Сервер удалён"); state.selectedPanelId = null; await pageServers();
        } else if (action === "sync-panel-inbounds") {
            await request(`/api/admin/panels/${encodeURIComponent(resourceId)}/sync-inbounds`, { method: "POST", body: {} });
            toast("Inbound синхронизированы"); await openServer(resourceId);
        } else if (action === "inbound-visibility") {
            const show = element.dataset.visible !== "1";
            await request(`/api/admin/panel-inbounds/${id}/visibility`, { method: "POST", body: { show_in_app: show } });
            toast(show ? "Inbound будет отображаться в приложении" : "Inbound скрыт в приложении");
            await openServer(state.selectedPanelId);
        } else if (action === "sync-inbounds") {
            if (!confirm("Запустить синхронизацию inbound со всеми активными панелями?")) return;
            await request("/api/admin/sync-inbounds", { method: "POST", body: {} }); toast("Синхронизация запущена"); await pageServers();
        } else if (action === "close-server") {
            const detail = $("#server-detail"); if (detail) detail.innerHTML = "";
            state.selectedPanelId = null;
        } else if (action === "close-modal") modalRoot.innerHTML = "";
        else if (action === "modal-backdrop") modalRoot.innerHTML = "";
        else if (action === "load-bulk") {
            const result = await request(`/api/admin/users/${id}/bulk`);
            const target = $("#bulk-result");
            const sources = (result.sources || []).map((source) => `<div class="data-row"><div><strong>${esc(source.server || source.server_id)}</strong><small>${esc(source.note || "")}</small></div>${badge(source.state || "—", source.state === "ok" ? "success" : "warning")}</div>`).join("");
            const servers = (result.servers || []).map((server) => `<div class="data-row"><div><strong>${esc(server.name || server.host)}</strong><small>${esc(`${server.protocol || ""}://${server.host || ""}:${server.port || ""}`)}</small></div>${server.stale ? badge("Устарел", "warning") : badge("Актуален", "success")}</div>`).join("");
            target.innerHTML = `<div class="notice">${result.active ? "Подписка активна" : "Подписка неактивна"}. ${number(result.count)} узлов · ${number(result.stale_count)} устарели.</div>${(result.warnings || []).map((w) => `<div class="notice warning mt-12">${esc(w)}</div>`).join("")}<span class="field-label mt-12">Основная ссылка</span><div class="copy-value"><code>${esc(result.url || "Не сформирована")}</code>${result.url ? `<button class="button small secondary" data-copy="${esc(result.url)}">Копировать</button>` : ""}</div><span class="field-label mt-12">Формат Xray</span><div class="copy-value"><code>${esc(result.xray_url || "Не сформирована")}</code>${result.xray_url ? `<button class="button small secondary" data-copy="${esc(result.xray_url)}">Копировать</button>` : ""}</div><div class="section-gap"><strong>Состояние источников</strong><div class="data-list">${sources || '<div class="empty-state">Источники не найдены</div>'}</div></div><div class="section-gap"><strong>Итоговые узлы</strong><div class="data-list">${servers || '<div class="empty-state">Нет активных узлов</div>'}</div></div><div class="button-row mt-12"><button class="button danger" data-action="bulk-rotate" data-user-id="${id}">Перевыпустить ссылку</button></div>`;
        } else if (action === "bulk-probe") {
            const result = await request(`/api/admin/users/${id}/bulk/probe`, { method: "POST", body: {} });
            const target = $("#bulk-result");
            target.innerHTML = `<div class="notice">Результат проверки источников:</div><div class="data-list">${(result.sources || []).map((item) => `<div class="data-row"><div><strong>${esc(item.server || item.server_id)}</strong><small>${esc(item.note || item.error || "")}</small></div>${badge(item.state || (item.ok ? "ok" : "error"), item.ok ? "success" : "warning")}</div>`).join("")}</div>`;
        } else if (action === "bulk-rotate") {
            if (!confirm("Перевыпустить ссылку мульти-подписки? Старая ссылка перестанет работать.")) return;
            const result = await request(`/api/admin/users/${id}/bulk/rotate`, { method: "POST", body: {} });
            const target = $("#bulk-result");
            target.innerHTML = `<div class="notice warning">Ссылка перевыпущена. Предыдущая больше не работает.</div><div class="copy-value mt-12"><code>${esc(result.url)}</code><button class="button small secondary" data-copy="${esc(result.url)}">Копировать</button></div><div class="copy-value mt-12"><code>${esc(result.xray_url)}</code><button class="button small secondary" data-copy="${esc(result.xray_url)}">Копировать</button></div>`;
        } else if (action === "save-server-order") {
            await request(`/api/admin/clients/${id}`, { method: "PATCH", body: { server_order: state.currentServerOrder } });
            toast("Порядок Primary / Fallback сохранён"); await pageUserDetail(id);
        } else if (action === "reset-server-order") {
            if (!confirm("Вернуть автоматический выбор серверов для пользователя?")) return;
            await request(`/api/admin/clients/${id}`, { method: "PATCH", body: { server_order: null } });
            toast("Включён автоматический выбор серверов"); await pageUserDetail(id);
        } else if (action === "login-passkey") {
            element.disabled = true;
            try {
                await loginWithPasskey();
                await loadSession();
            } catch (error) {
                const target = $("#passkey-login-error");
                if (target) target.textContent = error.name === "NotAllowedError" ? "Вход отменён или на устройстве нет подходящего Passkey" : error.message;
                element.disabled = false;
            }
        } else if (action === "mfa-passkey") {
            element.disabled = true;
            try {
                await authenticatePasskey();
                await loadSession();
            } catch (error) {
                const target = element.parentElement.querySelector(".passkey-error");
                if (target) target.textContent = error.message;
                else toast(error.message, "error");
            } finally { element.disabled = false; }
        } else if (action === "register-passkey-auth" || action === "register-passkey-settings") {
            element.disabled = true;
            const name = action === "register-passkey-auth" ? $("#passkey-name-auth")?.value : $("#passkey-name-settings")?.value;
            try {
                await registerPasskey(name);
                toast("Passkey зарегистрирован");
                if (action === "register-passkey-auth") await loadSession();
                else if (state.route === "settings/security") await pageSecurity();
                else await pageSettings();
            } catch (error) {
                toast(error.message, "error");
            } finally { element.disabled = false; }
        } else if (action === "delete-passkey") {
            if (!confirm("Удалить этот Passkey? Убедись, что у тебя останется другой способ MFA.")) return;
            await publicRequest(`/api/web/admin/passkeys/${id}/delete`, "POST", {});
            toast("Passkey удалён");
            if (state.route === "settings/security") await pageSecurity();
            else await pageSettings();
        } else if (action === "mfa-setup") {
            const data = await publicRequest("/api/web/mfa/setup", "POST", {});
            renderMfaSetup(data);
        } else if (action === "copy-secret") {
            await navigator.clipboard.writeText($("#mfa-secret")?.textContent || ""); toast("Секрет скопирован");
        }
    }

    document.addEventListener("click", async (event) => {
        if (!event.target.closest(".profile-menu-wrap")) {
            const menu = $("#profile-menu");
            if (menu) menu.hidden = true;
            $("[data-action=profile-menu]")?.setAttribute("aria-expanded", "false");
        }
        const userFilterButton = event.target.closest("[data-user-type], [data-user-online], [data-user-privacy]");
        if (userFilterButton) {
            if (userFilterButton.hasAttribute("data-user-type")) state.userFilters.type = userFilterButton.dataset.userType;
            else if (userFilterButton.hasAttribute("data-user-online")) state.userFilters.online = !state.userFilters.online;
            else {
                hideUserIdentifiers = !hideUserIdentifiers;
                try { sessionStorage.setItem(USER_PRIVACY_KEY, hideUserIdentifiers ? "1" : "0"); } catch (_) { /* sessionStorage ?????????? */ }
            }
            try { await pageUsers($("#users-filter")?.value || ""); } catch (error) { toast(error.message, "error"); }
            return;
        }
        const settingsTabButton = event.target.closest("[data-settings-tab]");
        if (settingsTabButton) { await pageSettings(settingsTabButton.dataset.settingsTab); return; }
        const routeButton = event.target.closest("[data-route]");
        if (routeButton) {
            state.route = routeButton.dataset.route;
            state.userTab = "actions";
            location.hash = `/${state.route}`;
            await renderRoute();
            return;
        }
        const userButton = event.target.closest("[data-open-user]");
        if (userButton) {
            state.route = `users/${userButton.dataset.openUser}`;
            state.userTab = "actions";
            location.hash = `/${state.route}`;
            await renderRoute();
            return;
        }
        const tab = event.target.closest("[data-user-tab]");
        if (tab) { state.userTab = tab.dataset.userTab; await pageUserDetail(Number(state.route.split("/")[1])); return; }
        const copy = event.target.closest("[data-copy]");
        if (copy) { await navigator.clipboard.writeText(copy.dataset.copy); toast("Скопировано"); return; }
        const orderUp = event.target.closest("[data-order-up]");
        const orderDown = event.target.closest("[data-order-down]");
        if (orderUp || orderDown) {
            const index = Number((orderUp || orderDown).dataset[orderUp ? "orderUp" : "orderDown"]);
            const next = index + (orderUp ? -1 : 1);
            if (next >= 0 && next < state.currentServerOrder.length) {
                [state.currentServerOrder[index], state.currentServerOrder[next]] = [state.currentServerOrder[next], state.currentServerOrder[index]];
                const target = $("#server-order-list");
                if (target) target.innerHTML = state.currentServerOrder.map((id, idx) => {
                    const panelName = (state.panels || []).find((p) => p.id === id)?.name || id;
                    return `<div class="data-row"><div><strong>${idx === 0 ? "Primary" : `Fallback ${idx}`}</strong><small>${esc(panelName)}</small></div><div class="button-row"><button class="button small secondary" data-order-up="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button><button class="button small secondary" data-order-down="${idx}" ${idx === state.currentServerOrder.length - 1 ? "disabled" : ""}>↓</button></div></div>`;
                }).join("");
            }
            return;
        }
        const server = event.target.closest("[data-open-server]");
        if (server) { try { await openServer(server.dataset.openServer); } catch (error) { toast(error.message, "error"); } return; }
        const historyPeriod = event.target.closest("[data-history-period]");
        if (historyPeriod) { try { await openServer(historyPeriod.dataset.panelId, historyPeriod.dataset.historyPeriod); } catch (error) { toast(error.message, "error"); } return; }
        const actionElement = event.target.closest("[data-action]");
        if (actionElement) {
            if (actionElement.dataset.action === "modal-backdrop" && event.target !== actionElement) return;
            if (actionElement.dataset.action === "profile-menu") {
                const menu = $("#profile-menu");
                const isOpen = menu && !menu.hidden;
                if (menu) menu.hidden = isOpen;
                actionElement.setAttribute("aria-expanded", String(!isOpen));
                return;
            }
            if (actionElement.dataset.action === "open-security") {
                $("#profile-menu").hidden = true;
                $("[data-action=profile-menu]").setAttribute("aria-expanded", "false");
                state.route = "settings/security";
                location.hash = "/settings/security";
                await renderRoute();
                return;
            }
            try { await handleAction(actionElement.dataset.action, actionElement); }
            catch (error) { toast(error.message || "Операция не выполнена", "error"); }
        }
    });

    document.addEventListener("submit", async (event) => {
        const form = event.target;
        event.preventDefault();
        try {
            if (form.id === "security-totp-form") {
                const code = new FormData(form).get("code");
                await publicRequest("/api/web/mfa/verify", "POST", { code });
                modalRoot.innerHTML = "";
                toast("2FA включена");
                await pageSecurity();
            } else if (form.id === "web-login-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                const data = await publicRequest("/api/web/login", "POST", values);
                if (data.ok) await loadSession();
            } else if (form.id === "mfa-form") {
                const code = new FormData(form).get("code");
                await publicRequest("/api/web/mfa/verify", "POST", { code });
                toast("Многофакторная защита подтверждена"); await loadSession();
            } else if (form.id === "user-identity-form") {
                const id = Number(state.route.split("/")[1]);
                const values = Object.fromEntries(new FormData(form).entries());
                await request(`/api/admin/users/${id}/identity`, { method: "POST", body: values });
                modalRoot.innerHTML = "";
                toast("Данные пользователя сохранены"); await pageUserDetail(id);
            } else if (form.id === "user-type-form") {
                const id = Number(state.route.split("/")[1]);
                const values = Object.fromEntries(new FormData(form).entries());
                if (values.subscription_type === "family_member" && !values.group_id) { toast("Выберите семью", "error"); return; }
                if (values.subscription_type !== "family_member") delete values.group_id;
                await request(`/api/admin/users/${id}/subscription`, { method: "POST", body: values });
                modalRoot.innerHTML = "";
                toast("Тип подписки обновлён"); await pageUserDetail(id);
            } else if (form.id === "user-renewal-form") {
                const id = Number(state.route.split("/")[1]);
                const values = Object.fromEntries(new FormData(form).entries());
                const mode = values.renew_mode;
                delete values.renew_mode;
                if (mode === "duration") delete values.access_until;
                else delete values.extend_months;
                if (values.access_until === "") values.access_until = null;
                await request(`/api/admin/users/${id}/subscription`, { method: "POST", body: values });
                modalRoot.innerHTML = "";
                toast("Срок подписки обновлён"); await pageUserDetail(id);
            } else if (form.id === "user-subscription-settings-form") {
                const id = Number(state.route.split("/")[1]);
                const values = Object.fromEntries(new FormData(form).entries());
                if (values.billing_day === "") values.billing_day = null;
                await request(`/api/admin/users/${id}/subscription`, { method: "POST", body: values });
                modalRoot.innerHTML = "";
                toast("Параметры подписки сохранены"); await pageUserDetail(id);
            } else if (form.id === "new-user-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                values.allow_placeholder = values.allow_placeholder === "1";
                if (values.access_until === "") delete values.access_until;
                if (values.price_amount === "") delete values.price_amount;
                if (values.billing_day === "") delete values.billing_day;
                if (values.group_id === "") delete values.group_id;
                await request("/api/admin/users", { method: "POST", body: values });
                modalRoot.innerHTML = ""; toast("Пользователь создан"); state.userFilters = { status: "", type: "", online: false }; await pageUsers("");
            } else if (form.id === "panel-create-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                await request("/api/admin/panels", { method: "POST", body: values });
                modalRoot.innerHTML = ""; toast("Панель проверена и добавлена"); await pageServers();
            } else if (form.id === "panel-edit-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                const panelId = values.panel_id; delete values.panel_id;
                await request(`/api/admin/panels/${encodeURIComponent(panelId)}`, { method: "POST", body: values });
                toast("Параметры панели сохранены"); await pageServers(); await openServer(panelId);
            } else if (form.id === "panel-secret-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                const panelId = values.panel_id; delete values.panel_id;
                if (!confirm("Заменить текущий секрет доступа? Старые реквизиты перестанут работать.")) return;
                await request(`/api/admin/panels/${encodeURIComponent(panelId)}/rotate-secret`, { method: "POST", body: values });
                toast("Секрет панели заменён"); await openServer(panelId);
            } else if (form.id === "inbound-name-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                const inboundId = values.inbound_id; delete values.inbound_id;
                await request(`/api/admin/inbounds/${inboundId}/display-name`, { method: "POST", body: values });
                modalRoot.innerHTML = ""; toast("Название inbound сохранено"); await openServer(state.selectedPanelId);
            } else if (form.id === "user-add-subscription-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                const userId = Number(values.user_id);
                const client = state.pendingPanelClientChoices?.[Number(values.client_index)];
                if (!client) throw new Error("Не удалось выбрать подключение");
                const result = await request(`/api/admin/clients/${userId}`, { method: "PATCH", body: { bindings: [{ panel_id: client.panel_id, email: client.email, label: client.comment || client.email, sub_id: client.sub_id, inbound_ids: client.inbound_ids || [] }] } });
                if (result.failures?.length) throw new Error(result.failures.map((item) => item.error).filter(Boolean).join("; ") || "Не удалось привязать подключение");
                modalRoot.innerHTML = ""; state.pendingPanelClientChoices = []; state.userTab = "subscriptions";
                toast(result.warnings?.length ? `Подключение добавлено. ${result.warnings[0]}` : "Подключение добавлено");
                await pageUserDetail(userId);
            } else if (form.id === "expenses-form") {
                const amount = new FormData(form).get("amount");
                await request("/api/admin/finance/expenses", { method: "POST", body: { amount } });
                toast("Расходы сохранены"); await pageSettings("finance");
            } else if (form.id === "settings-form") {
                const values = Object.fromEntries(new FormData(form).entries());
                await request("/api/admin/subscription-settings", { method: "POST", body: values });
                toast("Настройки сохранены"); await pageSettings();
            } else if (form.id === "broadcast-form") {
                const fd = new FormData(form);
                const selected = fd.getAll("user_ids").map(Number);
                const result = await request("/api/admin/broadcasts", { method: "POST", body: { type: fd.get("type"), text: fd.get("text"), user_ids: selected } });
                toast(`Рассылка завершена: ${result.sent ?? "отправлено"}`);
                await pageBroadcasts();
            }
        } catch (error) {
            if (form.id === "security-totp-form") {
                const target = $("#security-totp-error");
                if (target) target.textContent = error.message;
                return;
            }
            const errorNode = $("#auth-error");
            if (errorNode) errorNode.textContent = error.message;
            else toast(error.message || "Не удалось сохранить", "error");
        }
    });


    document.addEventListener("change", async (event) => {
        if (event.target.name === "subscription_type" && event.target.closest("#user-type-form")) {
            const groupField = $("#user-type-group-field");
            const isFamilyMember = event.target.value === "family_member";
            if (groupField) groupField.hidden = !isFamilyMember;
            const groupSelect = groupField?.querySelector("select");
            if (groupSelect) groupSelect.required = isFamilyMember;
            return;
        }
        if (event.target.name === "renew_mode") {
            const form = event.target.closest("form");
            form?.querySelectorAll("[data-renew-field]").forEach((field) => {
                field.hidden = field.dataset.renewField !== event.target.value;
            });
            return;
        }
        if (event.target.id === "users-status-filter") state.userFilters.status = event.target.value;
        else if (event.target.id === "users-type-filter") state.userFilters.type = event.target.value;
        else if (event.target.id === "users-online-filter") state.userFilters.online = event.target.checked;
        else return;
        try { await pageUsers($("#users-filter")?.value || ""); }
        catch (error) { toast(error.message, "error"); }
    });

    document.addEventListener("keydown", (event) => {
        if (event.key === "Escape") { modalRoot.innerHTML = ""; const menu = $("#profile-menu"); if (menu) menu.hidden = true; $("[data-action=profile-menu]")?.setAttribute("aria-expanded", "false"); }
    });

    window.addEventListener("hashchange", async () => {
        const route = location.hash.replace(/^#\/?/, "");
        if (route && route !== state.route && state.session?.mfa?.passed) {
            state.route = route;
            await renderRoute();
        }
    });

    loadSession();
})();
