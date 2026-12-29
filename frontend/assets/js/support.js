// Разделы «Поддержка», «Центр Lumica» и «Оплатить». Использует fetchJson/postJson из app.js.
(() => {
    const el = (id) => document.getElementById(id);
    let info = null;
    let secret = "";

    const openLink = (url) => {
        const tg = window.Telegram?.WebApp;
        const absolute = new URL(url, window.location.origin).href;
        if (absolute.startsWith("https://t.me/") && tg?.openTelegramLink) tg.openTelegramLink(absolute);
        else if (tg?.openLink) tg.openLink(absolute);
        else window.open(absolute, "_blank", "noopener");
    };
    const showId = (id) => {
        el("support-id").textContent = id || "ещё не создан";
        el("support-rotate").textContent = id ? "Перевыпустить ключ" : "Создать ключ";
    };
    const report = (error) => { el("support-note").textContent = error.message || "Не получилось, повторите"; };

    async function loadSupport() {
        info = await fetchJson("/api/support/info", false);
        showId(info.support_id);
    }

    document.addEventListener("click", (event) => {
        const screen = event.target.closest("[data-screen]")?.dataset.screen;
        if (screen === "screen-support") loadSupport().catch(report);
        if (screen === "screen-center") {
            fetchJson("/api/support/center", false)
                .then((data) => { el("center-status").textContent = data.status; })
                .catch((error) => { el("center-status").textContent = error.message; });
        }
    });
    el("pay-open-bot").addEventListener("click", () => window.Telegram?.WebApp?.close?.());
    el("support-telegram").addEventListener("click", () => info && openLink(info.telegram_url));
    el("support-site").addEventListener("click", () => info && openLink(info.site_url));
    el("support-rotate").addEventListener("click", async () => {
        if (info?.support_id && !window.confirm("Старый ключ перестанет работать, сайт потребует войти заново. Продолжить?")) return;
        try {
            const data = await postJson("/api/support/credentials");
            info = { ...info, support_id: data.support_id };
            secret = data.support_key;
            showId(data.support_id);
            el("support-key").textContent = secret;
            el("support-key-row").classList.remove("hidden");
            el("support-copy").classList.remove("hidden");
        } catch (error) {
            report(error);
        }
    });
    el("support-copy").addEventListener("click", async () => {
        try {
            await navigator.clipboard.writeText(`Support ID: ${info.support_id}\nSupport Key: ${secret}`);
            el("support-note").textContent = "Скопировано";
        } catch (error) {
            el("support-note").textContent = "Выделите и скопируйте вручную";
        }
    });
})();
