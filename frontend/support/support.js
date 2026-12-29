(() => {
    "use strict";
    const view = document.getElementById("view");
    const nav = document.getElementById("nav");
    let session = {};
    let flash = null; // одноразовые данные (код доступа, новый ключ)

    const STATUS = { unverified: "Unverified", open: "Открыто", in_progress: "В работе",
        waiting_user: "Ждёт вашего ответа", resolved: "Решено", closed: "Закрыто" };
    const PRIORITY = { low: "Низкий", normal: "Обычный", high: "Высокий", urgent: "Срочный" };
    const AUTHOR = { user: "Пользователь", guest: "Гость", admin: "Поддержка" };

    // Весь пользовательский текст вставляется только как текстовые узлы.
    function h(tag, props = {}, ...children) {
        const node = document.createElement(tag);
        for (const [key, value] of Object.entries(props)) {
            if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
            else if (value !== false && value != null) node.setAttribute(key, value === true ? "" : value);
        }
        node.append(...children.flat(Infinity).filter((c) => c != null && c !== false));
        return node;
    }
    const link = (href, text, cls) => h("a", { href, "data-link": true, class: cls }, text);
    const when = (iso) => (iso ? new Date(/[Z+]/.test(iso) ? iso : `${iso}Z`).toLocaleString("ru-RU") : "");

    async function call(url, body) {
        const options = { credentials: "same-origin", headers: {} };
        if (body !== undefined) {
            options.method = "POST";
            options.headers["X-Requested-With"] = "lumica-support";
            if (session.csrf_token) options.headers["X-CSRF-Token"] = session.csrf_token;
            if (body instanceof FormData) options.body = body;
            else {
                options.headers["Content-Type"] = "application/json";
                options.body = JSON.stringify(body);
            }
        }
        const response = await fetch(url, options);
        const data = await response.json().catch(() => ({}));
        if (!response.ok || !data.ok) {
            throw Object.assign(new Error(data.error || "Сервер не ответил. Повторите позже"), data);
        }
        return data;
    }

    function field(label, name, attrs = {}) {
        const tag = attrs.tag || "input";
        const id = `f-${name}-${Math.random().toString(36).slice(2, 7)}`;
        const props = { ...attrs, id, name };
        delete props.tag;
        return [h("label", { for: id }, label), h(tag, props)];
    }

    function form(button, handler, ...fields) {
        const error = h("p", { class: "error", role: "alert" });
        const submit = h("button", { type: "submit" }, button);
        return h("form", { class: "panel", onsubmit: async (event) => {
            event.preventDefault();
            submit.disabled = true;
            error.textContent = "";
            try {
                await handler(new FormData(event.target), Object.fromEntries(new FormData(event.target)));
            } catch (err) {
                error.textContent = err.message;
                if (err.mfa_required) await route();
            } finally {
                submit.disabled = false;
            }
        } }, fields, submit, error);
    }

    const filesField = () => field("Скриншоты или лог: PNG, JPG, WEBP, TXT, LOG, до 3 файлов по 5 МБ", "files",
        { type: "file", multiple: true, accept: ".png,.jpg,.jpeg,.webp,.txt,.log" });

    async function go(path) {
        history.pushState(null, "", path);
        await route();
    }

    async function signIn(data) {
        if (data.support_key) flash = { id: data.support_id, key: data.support_key };
        await go(data.redirect);
    }

    function flashPanel() {
        if (!flash) return null;
        const data = flash;
        flash = null;
        return h("div", { class: "panel", role: "status" },
            h("strong", {}, "Сохраните сейчас. Больше эти данные не покажутся."),
            data.number ? [h("p", {}, "Номер обращения"), h("p", { class: "secret" }, data.number),
                h("p", {}, "Код доступа"), h("p", { class: "secret" }, data.code)] : null,
            data.key ? [h("p", {}, "Support ID"), h("p", { class: "secret" }, data.id),
                h("p", {}, "Support Key"), h("p", { class: "secret" }, data.key)] : null);
    }

    function loginView() {
        return [
            h("h1", {}, "Вход"),
            new URLSearchParams(location.search).get("error")
                ? h("p", { class: "error" }, "Telegram не подтвердил вход. Попробуйте ещё раз.") : null,
            session.telegram_login
                ? h("a", { class: "button", href: "/auth/telegram/start" }, "Войти через Telegram") : null,
            h("h2", {}, "По Support ID и ключу"),
            form("Войти", async (_, v) => signIn(await call("/api/web/login", v)),
                field("Support ID", "support_id", { required: true, autocomplete: "username" }),
                field("Support Key", "support_key", { required: true, type: "password", autocomplete: "current-password" })),
            h("h2", {}, "Открыть гостевое обращение"),
            form("Открыть", async (_, v) => signIn(await call("/api/web/guest/open", v)),
                field("Номер обращения", "number", { required: true, placeholder: "LS-000001" }),
                field("Код доступа", "code", { required: true, type: "password" })),
            h("h2", {}, "Привязать старую подписку"),
            h("p", { class: "meta" }, "Код привязки выдаёт поддержка после проверки, что подписка ваша."),
            form("Привязать", async (_, v) => signIn(await call("/api/web/claim", v)),
                field("Код привязки", "code", { required: true })),
            h("p", {}, link("/tickets/new", "Написать без входа"), " (нежелательно: ответ и доступ сложнее)."),
            h("p", {}, h("a", { href: session.telegram_support, rel: "noopener" }, "Поддержка в Telegram")),
        ];
    }

    function newTicketView() {
        const guest = !session.user;
        return [
            h("h1", {}, "Новое обращение"),
            guest ? h("p", { class: "panel" }, "Лучше ", link("/login", "войти в аккаунт"),
                ": поддержка сразу увидит вашу подписку, а переписка не потеряется.") : null,
            form("Отправить обращение", async (data) => {
                const result = await call("/api/web/tickets", data);
                if (guest) flash = { number: result.number, code: result.access_code };
                await go(`/tickets/${result.id}`);
            },
            guest ? [field("Имя", "name", { required: true, maxlength: 120 }),
                field("Email для ответа", "email", { required: true, type: "email" }),
                field("Telegram username или ID (необязательно)", "telegram")]
                : field("Тема (необязательно)", "subject", { maxlength: 120 }),
            field("Устройство (необязательно)", "device", { maxlength: 120 }),
            field("Что случилось", "description", { tag: "textarea", required: true, maxlength: 8000 }),
            filesField()),
        ];
    }

    const ticketRow = (t, base) => h("a", { href: `${base}/${t.id}`, "data-link": true, class: "row" },
        h("strong", {}, t.subject),
        h("div", { class: "meta" }, [t.number, STATUS[t.status], t.is_guest ? "гость, Unverified" : "",
            base.startsWith("/admin") ? `приоритет: ${PRIORITY[t.priority]}` : "", when(t.updated_at)]
            .filter(Boolean).join(", ")));

    async function listView() {
        const { tickets } = await call("/api/web/tickets");
        return [h("h1", {}, "Мои обращения"), link("/tickets/new", "Создать обращение", "button"),
            tickets.length ? tickets.map((t) => ticketRow(t, "/tickets"))
                : h("p", {}, "Обращений пока нет. Если что-то не работает, создайте первое.")];
    }

    const thread = (ticket) => ticket.messages.map((m) => h("article",
        { class: `panel message ${m.author === "admin" ? "" : "mine"}` },
        h("div", { class: "meta" }, `${AUTHOR[m.author]}, ${when(m.created_at)}`),
        m.body,
        m.attachments.map((a) => h("div", {}, h("a", { href: `/api/web/attachments/${a.id}`, target: "_blank",
            rel: "noopener" }, a.filename)))));

    const replyForm = (url) => form("Отправить ответ", async (data) => {
        await call(url, data);
        await route();
    }, field("Сообщение", "body", { tag: "textarea", maxlength: 8000 }), filesField());

    async function ticketView(id) {
        const { ticket } = await call(`/api/web/tickets/${id}`);
        return [flashPanel(), h("h1", {}, ticket.subject),
            h("p", { class: "meta" }, `${ticket.number}, ${STATUS[ticket.status]}`),
            thread(ticket),
            ticket.status === "closed" ? h("p", {}, "Обращение закрыто.") : replyForm(`/api/web/tickets/${id}/messages`)];
    }

    // ------------------------------------------------------------ админ-панель
    async function mfaView(title = "Подтвердите вход") {
        const setup = h("div", {});
        const start = async () => {
            try {
                const data = await call("/api/web/mfa/setup", {});
                setup.replaceChildren(h("p", {}, "Добавьте ключ в приложение-аутентификатор:"),
                    h("p", { class: "secret" }, data.secret), h("a", { href: data.uri }, "Открыть в приложении"));
            } catch (err) {
                setup.replaceChildren(h("p", { class: "error" }, err.message));
            }
        };
        const hint = session.mfa.enrolled ? null : session.mfa.can_enroll
            ? h("button", { type: "button", onclick: start }, "Настроить аутентификатор")
            : h("p", {}, "Первая настройка: войдите через Telegram или выполните scripts/support_mfa.py на сервере.");
        return [h("h1", {}, title), hint, setup,
            form("Подтвердить", async (_, v) => {
                await call("/api/web/mfa/verify", v);
                await route();
            }, field("Код из приложения, 6 цифр", "code",
                { required: true, inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6 }))];
    }

    async function adminListView() {
        const status = new URLSearchParams(location.search).get("status") || "";
        const data = await call(`/api/web/admin/tickets?status=${encodeURIComponent(status)}`);
        const filter = h("select", { "aria-label": "Статус", onchange: (e) =>
            go(e.target.value ? `/admin_panel?status=${e.target.value}` : "/admin_panel") },
        h("option", { value: "" }, "Все статусы"),
        data.statuses.map((s) => h("option", { value: s, selected: s === status }, STATUS[s])));
        return [h("h1", {}, "Обращения"), filter,
            data.tickets.length ? data.tickets.map((t) => ticketRow(t, "/admin_panel/tickets"))
                : h("p", {}, "С таким статусом обращений нет.")];
    }

    async function adminTicketView(id) {
        const { ticket, statuses, priorities } = await call(`/api/web/admin/tickets/${id}`);
        const select = (name, values, labels) => [h("label", { for: `s-${name}` }, name === "status" ? "Статус" : "Приоритет"),
            h("select", { id: `s-${name}`, name }, values.map((v) =>
                h("option", { value: v, selected: v === ticket[name] }, labels[v])))];
        return [h("h1", {}, ticket.subject),
            h("p", { class: "meta" }, [ticket.number, ticket.device].filter(Boolean).join(", ")),
            ticket.guest ? h("p", { class: "panel" }, `Unverified. ${ticket.guest.name}, ${ticket.guest.email}`
                + (ticket.guest.telegram ? `, Telegram: ${ticket.guest.telegram}` : "")) : null,
            ticket.user_id ? h("p", {}, link(`/admin_panel/users/${ticket.user_id}`, "Карточка пользователя")) : null,
            form("Сохранить", async (_, v) => { await call(`/api/web/admin/tickets/${id}`, v); await route(); },
                select("status", statuses, STATUS), select("priority", priorities, PRIORITY)),
            thread(ticket), replyForm(`/api/web/admin/tickets/${id}/messages`)];
    }

    async function usersView() {
        const results = h("div", {});
        return [h("h1", {}, "Пользователи"),
            form("Найти", async (_, v) => {
                const { users } = await call(`/api/web/admin/users?q=${encodeURIComponent(v.q)}`);
                results.replaceChildren(...(users.length ? users.map((u) => h("a",
                    { class: "row", href: `/admin_panel/users/${u.id}`, "data-link": true },
                    `#${u.id} ${u.name || ""} ${u.username ? `@${u.username}` : ""}`))
                    : [h("p", {}, "Никого не нашли. Проверьте ID.")]));
            }, field("ID, Telegram ID, username или Support ID", "q", { required: true })),
            results];
    }

    async function userView(id) {
        const data = await call(`/api/web/admin/users/${id}`);
        const user = data.user;
        const output = h("p", { role: "status" });
        const action = (label, path, confirmText) => h("button", { type: "button", class: "quiet", onclick: async (e) => {
            // Подтверждение встроено: второе нажатие выполняет действие.
            if (e.target.dataset.armed !== "1") {
                e.target.dataset.armed = "1";
                output.textContent = confirmText;
                return;
            }
            e.target.dataset.armed = "";
            const run = async () => {
                const result = await call(`/api/web/admin/users/${id}/${path}`, {});
                output.replaceChildren(result.code ? h("span", {}, "Код привязки на 24 часа: ",
                    h("span", { class: "secret" }, result.code)) : "Доступ отозван.");
            };
            try {
                await run();
            } catch (err) {
                if (!err.step_up) { output.textContent = err.message; return; }
                output.replaceChildren(form("Подтвердить и выполнить", async (_, v) => {
                    await call("/api/web/mfa/verify", v);
                    await run();
                }, field("Новый код из аутентификатора", "code", { required: true, inputmode: "numeric", maxlength: 6 })));
            }
        } }, label);
        const lines = (title, items, format) => [h("h2", {}, title),
            items.length ? items.map((i) => h("p", {}, format(i))) : h("p", { class: "meta" }, "Нет")];
        return [h("h1", {}, user.name || `Пользователь #${user.id}`),
            h("p", { class: "meta" }, `user_id ${user.id}, Telegram ID ${user.telegram_id || "нет"}, `
                + `Support ID ${user.support_id || "не создан"}`),
            user.is_admin ? null : [action("Выдать код привязки", "claim-code",
                "Выдавайте только после проверки владения подпиской. Нажмите ещё раз."),
            action("Отозвать доступ", "revoke", "Сессии и ключ будут удалены. Нажмите ещё раз."), output],
            lines("Подписки", data.subscriptions, (s) =>
                `#${s.id}: ${s.status}${s.frozen ? ", заморожена" : ""}${s.until ? `, до ${when(s.until)}` : ""}`),
            lines("Клиенты VPN", data.clients, (c) => `client_id ${c.id}: ${c.label || c.protocol}, ${c.status}`),
            h("h2", {}, "Обращения"), data.tickets.map((t) => ticketRow(t, "/admin_panel/tickets"))];
    }

    async function logView() {
        const { entries } = await call("/api/web/admin/log");
        return [h("h1", {}, "Журнал действий"), entries.map((e) => h("p", { class: "row" },
            `${when(e.created_at)}: #${e.actor} ${e.action} ${e.target || ""} ${e.details ? JSON.stringify(e.details) : ""}`))];
    }

    // ------------------------------------------------------------ маршруты
    function renderNav() {
        const items = [];
        if (location.pathname.startsWith("/admin_panel")) {
            items.push(link("/admin_panel", "Обращения"), link("/admin_panel/users", "Пользователи"),
                link("/admin_panel/log", "Журнал"), link("/tickets", "Обычный режим"));
        } else {
            if (session.user) items.push(link("/tickets", "Мои обращения"));
            if (session.is_admin) items.push(link("/admin_panel", "Админка"));
        }
        if (session.authenticated) {
            items.push(h("a", { href: "/login", onclick: async (e) => {
                e.preventDefault();
                await call("/api/web/logout", {});
                await go("/login");
            } }, "Выйти"));
        } else items.push(link("/login", "Войти"));
        nav.replaceChildren(...items);
    }

    async function page() {
        const path = location.pathname.replace(/\/+$/, "") || "/";
        let match;
        if (path.startsWith("/admin_panel")) {
            if (!session.is_admin) return go(session.authenticated ? "/tickets" : "/login");
            if (!session.mfa.passed) return mfaView();
            if ((match = path.match(/^\/admin_panel\/tickets\/(\d+)$/))) return adminTicketView(match[1]);
            if ((match = path.match(/^\/admin_panel\/users\/(\d+)$/))) return userView(match[1]);
            if (path === "/admin_panel/users") return usersView();
            if (path === "/admin_panel/log") return logView();
            return adminListView();
        }
        if (path === "/tickets/new") return newTicketView();
        if ((match = path.match(/^\/tickets\/(\d+)$/))) {
            return session.authenticated ? ticketView(match[1]) : go("/login");
        }
        if (path === "/login") return loginView();
        if (path === "/tickets") {
            if (session.user) return listView();
            return go(session.guest_ticket_id ? `/tickets/${session.guest_ticket_id}` : "/login");
        }
        return session.user ? listView() : loginView(); // "/" и "/support"
    }

    async function route() {
        try {
            session = await call("/api/web/session");
            renderNav();
            const content = await page();
            if (content) view.replaceChildren(...[content].flat(Infinity).filter(Boolean));
        } catch (err) {
            view.replaceChildren(h("p", { class: "error" }, err.message), link("/login", "Перейти ко входу"));
        }
    }

    document.addEventListener("click", (event) => {
        const anchor = event.target.closest("a[data-link]");
        if (!anchor || event.ctrlKey || event.metaKey) return;
        event.preventDefault();
        go(anchor.getAttribute("href"));
    });
    window.addEventListener("popstate", route);
    route();
})();
