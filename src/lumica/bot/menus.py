"""Главное меню бота (клиент / администратор) и просмотр подписок."""

from __future__ import annotations

import asyncio
import html
import os
from decimal import Decimal, InvalidOperation

from aiogram import Router, types
from aiogram.exceptions import TelegramAPIError
from aiogram.filters import Command
from aiogram.types import (
    BufferedInputFile, CallbackQuery, CopyTextButton, InlineKeyboardButton, InlineKeyboardMarkup,
    InputMediaDocument, WebAppInfo,
)

from lumica.domain.models import (
    Application, AppSetting, Group, Panel, Subscription, SubscriptionVpnAccount, User, VpnAccount,
)
from lumica.infra.db import SessionLocal
from lumica.services import groups as group_service
from lumica.services import subscription_links as subscription_links_module
from lumica.services.bulk.links import bulk_urls, public_base_url
from lumica.services.panel_sub import sub_prefixes, subscription_url
from lumica.services.bulk.service import get_or_create_token, has_active_subscription, has_bulk_sources
from lumica.services.panel_labels import server_code
from lumica.services.roles import is_authorized, load_role_bindings, role_allows
from lumica.services.support import identity as support_identity
from lumica.services.support import oidc as support_oidc
from lumica.services.support import security as support_security

from .rich import answer_collapsible

router = Router(name="menus")
SUPPORT_ROTATE_LIMITER = support_security.RateLimiter()

DEFAULT_WEBAPP_URL = "https://lumica.duckdns.org/"
USER_GREETING = (
    "Здравствуйте! Добро пожаловать в инфраструктуру Lumica. Здесь вы можете посмотреть подписки, "
    "статус инфраструктуры и связаться с поддержкой."
)
HELP_TEXT = "🌐 Центр Lumica"

# Состояние клиента определяет, какое меню ему показывать.
STATE_ACTIVE = "active"        # подписка найдена
STATE_APPLICANT = "applicant"  # подписки нет, но заявка уже подана
STATE_NEW = "new"              # подписки нет и заявки нет
APPLICATION_OPEN_STATUSES = ("new", "reviewing", "need_more_info")
APPLICATION_STATUS_LABELS = {
    "new": "на рассмотрении ⏳",
    "reviewing": "рассматривается ⏳",
    "need_more_info": "нужна дополнительная информация ✍️",
    "approved": "одобрена ✅",
    "rejected": "отклонена ❌",
    "cancelled": "отменена",
}
GREETINGS = {
    STATE_ACTIVE: USER_GREETING,
    STATE_NEW: (
        "Здравствуйте! Добро пожаловать в Lumica.\n\n"
        "Подписка не найдена 😔 Если вы уже пользуетесь Lumica, нажмите «Регистрация» и оставьте заявку, "
        "мы добавим связь. Если вы здесь впервые, оставьте заявку так же."
    ),
    STATE_APPLICANT: "Здравствуйте! Ваша заявка принята и ждёт рассмотрения ✨ Статус можно посмотреть кнопкой ниже.",
}
ADMIN_GREETING = "Добро пожаловать в Lumica"


def webapp_url() -> str:
    """URL mini app. WEBAPP_URL из .env имеет приоритет (кроме заглушки example.com)."""
    value = os.getenv("WEBAPP_URL", "").strip()
    if not value or "example.com" in value:
        return DEFAULT_WEBAPP_URL
    return value


def support_url() -> str:
    return os.getenv("SUPPORT_URL", "https://t.me/NovenWrk")


def user_menu(state: str = STATE_ACTIVE) -> InlineKeyboardMarkup:
    support_center_row = [
        InlineKeyboardButton(text="🛟 Поддержка", callback_data="menu:support"),
        InlineKeyboardButton(text="🌐 Центр Lumica", callback_data="menu:help"),
    ]
    settings_row = [InlineKeyboardButton(text="⚙️ Настройки", callback_data="menu:settings")]
    if state == STATE_NEW:
        return InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="📝 Регистрация", callback_data="menu:register")],
            support_center_row,
            settings_row,
        ])
    if state == STATE_APPLICANT:
        return InlineKeyboardMarkup(inline_keyboard=[
            [InlineKeyboardButton(text="📨 Статус заявки", callback_data="menu:appstatus")],
            support_center_row,
            settings_row,
        ])
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="📋 Подписка", callback_data="menu:subscription"),
            InlineKeyboardButton(text="💳 Оплатить", callback_data="menu:pay"),
        ],
        support_center_row,
        settings_row,
    ])


def admin_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="Открыть mini app", web_app=WebAppInfo(url=webapp_url()))],
        [InlineKeyboardButton(text="Подписка", callback_data="menu:subscription")],
        [InlineKeyboardButton(text="Настройки", callback_data="menu:settings")],
    ])


NO_DETAILS_TEXT = "Реквизиты для вас пока не настроены. Напишите в рабочий аккаунт"


def no_details_keyboard() -> InlineKeyboardMarkup:
    """[Меню] [Аккаунт] - под сообщением, что реквизиты ещё не настроены."""
    return InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="Меню", callback_data="menu:main"),
        InlineKeyboardButton(text="Аккаунт", url=support_url()),
    ]])


def page_back_keyboard(label: str) -> InlineKeyboardMarkup:
    """Кнопка внизу страницы возвращает в меню, меняя это же сообщение."""
    return InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text=label, callback_data="menu:back")]])


def menu_button() -> InlineKeyboardMarkup:
    """Одна кнопка «Меню» - возвращает в стандартное меню, как при приветствии."""
    return InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="Меню", callback_data="menu:main")]])


def is_admin_telegram_user(user: User | None, telegram_id: int) -> bool:
    if user is not None and role_allows(user.role, "admin"):
        return True
    return is_authorized(telegram_id, "admin", load_role_bindings())


# ---------------------------------------------------------- состояние серверов

PANEL_MONITOR_STATE_KEY = "telegram.panel_monitor_state"
EXCELLENT_CPU_BELOW = 50.0
EXCELLENT_RAM_BELOW = 80.0


def server_condition(health: str | None, cpu: float | None, ram: float | None) -> tuple[str, str]:
    """(эмодзи, слово): недоступен / отличное / среднее / доступен (нет данных о нагрузке).

    «Отличное» - CPU ниже 50% и RAM ниже 80%; если хотя бы одно условие не
    выполнено - «среднее»."""
    if str(health or "").lower() == "red":
        return "🔴", "недоступен"
    if cpu is None or ram is None:
        return "🟢", "доступен"
    if cpu < EXCELLENT_CPU_BELOW and ram < EXCELLENT_RAM_BELOW:
        return "🟢", "отличное"
    return "🟡", "среднее"


def servers_status_text(db) -> str:
    """Блок «Состояние серверов» для клиентов: все активные серверы сразу."""
    row = db.query(AppSetting).filter(AppSetting.key == PANEL_MONITOR_STATE_KEY).first()
    state = row.value_json if row and isinstance(row.value_json, dict) else {}
    lines: list[str] = []
    for panel in db.query(Panel).filter(Panel.is_active == 1).order_by(Panel.name.asc()).all():
        entry = state.get(panel.id) if isinstance(state.get(panel.id), dict) else {}
        health = panel.health_status or entry.get("health_status")
        emoji, word = server_condition(health, entry.get("cpu"), entry.get("mem"))
        lines.append(f"{emoji} {html.escape(panel.name)} - {word}")
    if not lines:
        return ""
    return "🌍 Состояние серверов\n" + "\n".join(lines)


def client_state(db, telegram_id) -> str:
    """Подписка найдена (есть подписка, подключения или семья) / есть открытая заявка / ничего нет."""
    user = db.query(User).filter(User.telegram_id == str(telegram_id)).first()
    if user is None:
        return STATE_NEW
    has_subscription = (
        db.query(Subscription.id).filter(Subscription.user_id == user.id, Subscription.status != "draft").first()
        is not None
    )
    has_accounts = (
        db.query(VpnAccount.id).filter(VpnAccount.user_id == user.id, VpnAccount.status == "active").first()
        is not None
    )
    if has_subscription or has_accounts or user.group_id:
        return STATE_ACTIVE
    has_application = (
        db.query(Application.id)
        .filter(Application.user_id == user.id, Application.status.in_(APPLICATION_OPEN_STATUSES))
        .first()
        is not None
    )
    return STATE_APPLICANT if has_application else STATE_NEW


def resolve_menu_context(telegram_id: int) -> tuple[bool, str]:
    """(администратор ли, состояние клиента) для выбора меню."""
    with SessionLocal() as db:
        user = db.query(User).filter(User.telegram_id == str(telegram_id)).first()
        is_admin = is_admin_telegram_user(user, telegram_id)
        return is_admin, STATE_ACTIVE if is_admin else client_state(db, telegram_id)


def main_menu_content(is_admin: bool, state: str = STATE_ACTIVE) -> tuple[str, InlineKeyboardMarkup]:
    if is_admin:
        return ADMIN_GREETING, admin_menu()
    return GREETINGS.get(state, USER_GREETING), user_menu(state)


async def answer_main_menu(message: types.Message, *, is_admin: bool, state: str = STATE_ACTIVE) -> None:
    text, markup = main_menu_content(is_admin, state)
    await message.answer(text, reply_markup=markup)


async def show_main_menu_in_place(query: CallbackQuery) -> None:
    """Возвращает главное меню в этом же сообщении (с учётом администратора и состояния клиента)."""
    if not query.from_user:
        return
    is_admin, state = resolve_menu_context(query.from_user.id)
    text, markup = main_menu_content(is_admin, state)
    await _show_page(query, text, markup)


async def _show_page(query: CallbackQuery, text: str, markup: InlineKeyboardMarkup) -> None:
    """Меняет текущее сообщение на «страницу»; если изменить нельзя - отправляет новое."""
    if not query.message:
        return
    try:
        await query.message.edit_text(text, reply_markup=markup, parse_mode="HTML")
    except TelegramAPIError:
        await query.message.answer(text, reply_markup=markup, parse_mode="HTML")


# --------------------------------------------------------------- подписки

def _fmt_price(value) -> str:
    if value is None or value == "":
        return "—"
    try:
        text = f"{Decimal(str(value)):f}"
    except InvalidOperation:
        return str(value)
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return f"{text} ₽"


def _fmt_until(subscription: Subscription) -> str:
    if (subscription.status or "").strip().lower() == "lifetime":
        return "Бессрочно"
    return subscription.access_until.strftime("%d.%m.%Y") if subscription.access_until else "не указана"


def user_accounts(db, user_id: int) -> list[VpnAccount]:
    return (
        db.query(VpnAccount)
        .filter(VpnAccount.user_id == user_id, VpnAccount.status == "active")
        .order_by(VpnAccount.id.asc())
        .all()
    )


def subscription_links(db, subscription: Subscription) -> list[tuple[str | None, str]]:
    """Ссылки подписки как (подпись сервера, ссылка): по одной на клиента панели.
    Логика выбора ссылки та же, что в mini app: см. services/subscription_links.py."""
    accounts = (
        db.query(VpnAccount)
        .join(SubscriptionVpnAccount, SubscriptionVpnAccount.vpn_account_id == VpnAccount.id)
        .filter(SubscriptionVpnAccount.subscription_id == subscription.id)
        .order_by(VpnAccount.id.asc())
        .all()
    )
    return account_links(db, accounts or user_accounts(db, subscription.user_id))


def account_links(db, accounts: list[VpnAccount]) -> list[tuple[str | None, str]]:
    """Ссылки по подключениям клиента. Нужны и тогда, когда у клиента ещё нет записи подписки
    (подключения привязали, а срок и цену не назначали): ссылки всё равно выдаём."""
    links: list[tuple[str | None, str]] = []
    seen: set[str] = set()
    for account in accounts:
        meta = account.meta_json if isinstance(account.meta_json, dict) else {}
        panel = db.query(Panel).filter(Panel.id == meta.get("panel_id")).first() if meta.get("panel_id") else None
        extra_roots = [root] if panel and (root := subscription_links_module.panel_root(panel.base_url)) else []
        prefixes = sub_prefixes(panel) if panel else None
        candidates = subscription_links_module.build_subscription_urls(
            meta.get("sub_id"), meta.get("sub_url"), extra_roots=extra_roots,
            prefixes=[prefixes.classic] if prefixes and prefixes.classic else [],
        )
        url = subscription_links_module.pick_subscription_url(candidates)
        if url and url not in seen:
            seen.add(url)
            links.append((server_code(panel), url))
        # JSON-подписка, если она включена в панели: отдельной строкой под обычной ссылкой
        json_url = subscription_url(prefixes.json if prefixes else None, meta.get("sub_id"))
        if json_url and json_url not in seen:
            seen.add(json_url)
            links.append((f"{server_code(panel)} (JSON)" if server_code(panel) else "JSON", json_url))
    return links


def format_subscription_message(
    subscription: Subscription,
    links: list,
    *,
    hide_billing: bool = False,
    owner_name: str | None = None,
    billing_note: str | None = None,
    multi_url: str | None = None,
) -> str:
    """HTML-текст подписки.

    Порядок: основная информация, мульти-подписка (если есть), остальные подписки.
    Своя подписка: срок оплаты и цена, затем для каждого сервера подпись
    «Сервер "De":» и ссылка цитатой. Подписка участника группы (её видит
    администратор): имя участника и ссылки, без срока и цены."""
    lines: list[str] = []
    if owner_name:
        lines += ["Подписка участника группы", f"👤 {html.escape(owner_name)}"]
    else:
        lines.append("Ваша подписка")
        lines.append("")
        if billing_note:  # записи подписки нет: вместо срока и цены - пояснение
            lines.append(billing_note)
        elif hide_billing:
            lines.append("Дату оплаты и стоимость семейной подписки видит только администратор группы.")
        else:
            lines.append(f"Дата оплаты до: {_fmt_until(subscription)}")
            lines.append(f"Цена: {_fmt_price(subscription.price_amount)}")
    entries = [(None, item) if isinstance(item, str) else item for item in links]
    notes = str(getattr(subscription, "notes", None) or "").strip()
    if multi_url:
        lines += [
            "",
            "🔗 Мульти-подписка:",
            f"<blockquote><code>{html.escape(multi_url)}</code>\n"
            "Все серверы в одной ссылке. Основной и запасные серверы выбирает Lumica.</blockquote>",
        ]
    if not entries and not notes and not multi_url:
        lines += ["", "Ссылка на подписку пока не выдана. Напишите в рабочий аккаунт."]
        return "\n".join(lines)
    for label, url in entries:
        title = f'Сервер "{html.escape(label, quote=False)}":' if label else "Ссылка:"
        lines += ["", title, f"<blockquote><code>{html.escape(url)}</code></blockquote>"]
    if notes:  # отдельные прокси-ссылки - в самом низу, цитатой
        lines += ["", "Прокси-ссылки:", f"<blockquote>{html.escape(notes[:2500])}</blockquote>"]
    return "\n".join(lines)


def multi_subscription_url(db, user: User) -> str | None:
    """Bulk-ссылка или None, если выдавать нечего: подписка не активна,
    у клиента нет подключений со ссылкой или не удалось определить адрес сервиса."""
    if not (has_active_subscription(db, user.id) and has_bulk_sources(db, user.id)):
        return None
    base = public_base_url(webapp_url())
    if not base:
        return None
    url, _forced_xray = bulk_urls(get_or_create_token(db, user.id), base)
    return url


def _display_name(user: User) -> str:
    return user.name or (f"@{user.username}" if user.username else f"id{user.telegram_id}")


def collect_subscription_messages(db, user: User | None) -> list[str]:
    if user is None:
        return ["Вы ещё не зарегистрированы. Отправьте /start, чтобы оставить заявку."]
    group = db.query(Group).filter(Group.id == user.group_id).first() if user.group_id else None
    is_group_admin = bool(group and group_service.is_group_admin(user, group))
    hide_billing = bool(group and not is_group_admin)

    def _subs(user_id: int) -> list[Subscription]:
        return (
            db.query(Subscription)
            .filter(Subscription.user_id == user_id, Subscription.status != "draft")
            .order_by(Subscription.id.asc())
            .all()
        )

    messages: list[str] = []
    own = _subs(user.id)
    multi = multi_subscription_url(db, user)  # одна на клиента - показываем в первом сообщении
    if not own:
        links = account_links(db, user_accounts(db, user.id))
        if links:
            if group and not is_group_admin:
                admin = db.query(User).filter(User.id == group.admin_user_id).first() if group.admin_user_id else None
                note = (
                    f"Оплату вносит администратор группы «{html.escape(_display_name(admin))}»."
                    if admin else "Оплату вносит администратор группы."
                )
            else:
                note = "Срок оплаты и цена пока не назначены."
            messages.append(format_subscription_message(None, links, billing_note=note, multi_url=multi))
        else:
            messages.append("Подписок пока нет.")
    for index, item in enumerate(own):
        messages.append(format_subscription_message(
            item, subscription_links(db, item), hide_billing=hide_billing, multi_url=None if index else multi,
        ))

    if is_group_admin:
        members = db.query(User).filter(User.group_id == group.id, User.id != user.id).order_by(User.id.asc()).all()
        for member in members:
            member_subs = _subs(member.id)
            name = _display_name(member)
            member_multi = multi_subscription_url(db, member)
            if not member_subs:
                member_links = account_links(db, user_accounts(db, member.id))
                if member_links:  # у участника своей записи подписки нет, но ссылки выданы
                    messages.append(format_subscription_message(None, member_links, owner_name=name, multi_url=member_multi))
                else:
                    messages.append(f"👤 {html.escape(name)}\nПодписки нет.")
                continue
            for index, item in enumerate(member_subs):
                messages.append(format_subscription_message(
                    item, subscription_links(db, item), owner_name=name, multi_url=None if index else member_multi,
                ))
    return messages


def _load_subscription_texts(telegram_id: int) -> list[str]:
    with SessionLocal() as db:
        user = db.query(User).filter(User.telegram_id == str(telegram_id)).first()
        texts = collect_subscription_messages(db, user)
        db.commit()  # токен Bulk-ссылки создаётся при первом запросе - его нужно сохранить
        return texts


async def send_subscription_info(message: types.Message, tg_user: types.User) -> None:
    # Проверка ссылок ходит в сеть - выполняем в потоке, чтобы не блокировать бота.
    texts = await asyncio.to_thread(_load_subscription_texts, tg_user.id)
    for text in texts:
        await answer_collapsible(message, text)


# ------------------------------------------------------------------ колбэки

@router.message(Command("menu"))
async def cmd_menu(message: types.Message) -> None:
    """/menu - показать главное меню ещё раз."""
    if not message.from_user:
        return
    is_admin, state = resolve_menu_context(message.from_user.id)
    await answer_main_menu(message, is_admin=is_admin, state=state)


@router.callback_query(lambda query: query.data == "menu:main")
async def menu_main(query: CallbackQuery) -> None:
    await query.answer()
    if not query.from_user or not query.message:
        return
    is_admin, state = resolve_menu_context(query.from_user.id)
    await answer_main_menu(query.message, is_admin=is_admin, state=state)


@router.callback_query(lambda query: query.data == "menu:subscription")
async def subscription_menu(query: CallbackQuery) -> None:
    await query.answer()
    if query.from_user and query.message:
        await send_subscription_info(query.message, query.from_user)


def support_site_url() -> str:
    """Публичная страница входа в поддержку на том же домене, что и Mini App."""
    base = support_oidc.site_url()
    if not base:
        from urllib.parse import urlsplit

        parsed = urlsplit(public_base_url(fallback=webapp_url()))
        base = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else ""
    return f"{base.rstrip('/')}/login" if base else ""


def _is_private_user_chat(query: CallbackQuery) -> bool:
    if not query.from_user or not query.message:
        return False
    chat = getattr(query.message, "chat", None)
    if chat is None:
        return True
    return getattr(chat, "type", None) == "private" and getattr(chat, "id", None) == query.from_user.id


def _load_support_credentials(telegram_user) -> tuple[str, str]:
    with SessionLocal() as db:
        user = support_identity.resolve_telegram_user(
            db, str(telegram_user.id), telegram_user.full_name, telegram_user.username
        )
        support_id, key = support_identity.get_or_create_credentials(db, user.id)
        db.commit()
        return support_id, key


def support_page_text(support_id: str, key: str) -> str:
    account_url = html.escape(support_url(), quote=True)
    site_url = support_site_url()
    site_link = f'<a href="{html.escape(site_url, quote=True)}">клик</a>' if site_url else "недоступен"
    return (
        "Для обращения в поддержку вы можете написать на рабочий аккаунт:\n"
        f'<a href="{account_url}">рабочий аккаунт Lumica</a>\n\n'
        f"Также можете воспользоваться сайтом: {site_link}\n\n"
        "Ваш персональный вход\n"
        f"Логин: <code>{html.escape(support_id)}</code>\n"
        f"Пароль: <code>{html.escape(key)}</code>\n\n"
        "Сохраните эти данные где-нибудь в заметках — они понадобятся при обращении в поддержку."
    )


def support_copy_text(support_id: str, key: str) -> str:
    """Вся информация для поддержки в одном тексте, который Telegram копирует кнопкой."""
    site_url = support_site_url() or "недоступен"
    return "\n".join((
        f"Контакт: {support_url()}",
        f"Сайт: {site_url}",
        f"Логин: {support_id}",
        f"Пароль: {key}",
    ))


def support_file_content(support_id: str, key: str) -> str:
    """Полная информация для файла, включая оба адреса поддержки."""
    site_url = support_site_url() or "недоступен"
    return "\n".join((
        "Lumica — данные для обращения в поддержку",
        "",
        f"Рабочий аккаунт: {support_url()}",
        f"Сайт: {site_url}",
        "",
        f"Логин: {support_id}",
        f"Пароль: {key}",
        "",
        "Храните этот файл в безопасном месте.",
    ))


def support_keyboard(support_id: str, key: str) -> InlineKeyboardMarkup:
    copy_text = support_copy_text(support_id, key)
    if len(copy_text) > 256:
        raise ValueError("Support information exceeds Telegram CopyTextButton's 256-character limit")
    return InlineKeyboardMarkup(inline_keyboard=[
        [
            InlineKeyboardButton(text="📋 Скопировать", copy_text=CopyTextButton(text=copy_text)),
            InlineKeyboardButton(text="💾 Сохранить", callback_data="support:save"),
        ],
        [
            InlineKeyboardButton(text="Назад", callback_data="menu:back"),
            InlineKeyboardButton(text="🔄 Перевыпустить", callback_data="support:rotate"),
        ],
    ])


@router.callback_query(lambda query: query.data == "menu:support")
async def support_menu(query: CallbackQuery) -> None:
    if not query.from_user or not query.message:
        await query.answer()
        return
    if not _is_private_user_chat(query):
        await query.answer("Персональные данные доступны только в личном чате с ботом.", show_alert=True)
        return
    await query.answer()
    support_id, key = _load_support_credentials(query.from_user)
    await _show_page(query, support_page_text(support_id, key), support_keyboard(support_id, key))


@router.callback_query(lambda query: query.data == "support:save")
async def save_support_credentials(query: CallbackQuery) -> None:
    if not query.from_user or not query.message:
        await query.answer()
        return
    if not _is_private_user_chat(query):
        await query.answer("Персональные данные доступны только в личном чате с ботом.", show_alert=True)
        return

    support_id, key = _load_support_credentials(query.from_user)
    document = BufferedInputFile(
        support_file_content(support_id, key).encode("utf-8"),
        filename="lumica-support-access.txt",
    )
    media = InputMediaDocument(
        media=document,
        caption=support_page_text(support_id, key),
        parse_mode="HTML",
    )

    # Bot API 7.11+ позволяет превратить исходное текстовое сообщение в документ.
    # Карточка остаётся на месте, но все старые кнопки удаляются.
    try:
        await query.message.edit_media(
            media=media,
            reply_markup=InlineKeyboardMarkup(inline_keyboard=[]),
        )
    except TelegramAPIError:
        await query.answer("Не удалось прикрепить файл. Попробуйте ещё раз.", show_alert=True)
        return

    await query.answer("Файл с данными сохранён")
    is_admin, state = resolve_menu_context(query.from_user.id)
    menu_text, menu_markup = main_menu_content(is_admin, state)
    await query.message.answer(menu_text, reply_markup=menu_markup, parse_mode="HTML")


@router.callback_query(lambda query: query.data == "support:rotate")
async def rotate_support_credentials(query: CallbackQuery) -> None:
    if not query.from_user or not query.message:
        await query.answer()
        return
    if not _is_private_user_chat(query):
        await query.answer("Персональные данные доступны только в личном чате с ботом.", show_alert=True)
        return
    if not SUPPORT_ROTATE_LIMITER.allow(f"rotate:{query.from_user.id}", 5, 3600):
        await query.answer("Слишком часто. Попробуйте позже.", show_alert=True)
        return
    with SessionLocal() as db:
        user = support_identity.resolve_telegram_user(
            db, str(query.from_user.id), query.from_user.full_name, query.from_user.username
        )
        support_id, key = support_identity.issue_credentials(db, user.id)
        db.commit()
    await query.answer("Данные перевыпущены")
    await _show_page(query, support_page_text(support_id, key), support_keyboard(support_id, key))


@router.callback_query(lambda query: query.data == "menu:help")
async def help_menu(query: CallbackQuery) -> None:
    """Центр Lumica: пока показывает мониторинг инфраструктуры."""
    await query.answer()
    with SessionLocal() as db:
        status = servers_status_text(db)
    text = HELP_TEXT + "\n\n" + (status or "Состояние серверов пока недоступно.")
    await _show_page(query, text, page_back_keyboard("Назад"))


@router.callback_query(lambda query: query.data == "menu:back")
async def back_to_menu(query: CallbackQuery) -> None:
    """Возврат на главное меню в этом же сообщении."""
    await query.answer()
    await show_main_menu_in_place(query)


@router.callback_query(lambda query: query.data == "menu:appstatus")
async def application_status_menu(query: CallbackQuery) -> None:
    """Страница «Статус заявки» в стиле регистрации; «Меню» возвращает главное меню в этом же сообщении."""
    await query.answer()
    if not query.from_user:
        return
    with SessionLocal() as db:
        user = db.query(User).filter(User.telegram_id == str(query.from_user.id)).first()
        application = (
            db.query(Application).filter(Application.user_id == user.id).order_by(Application.id.desc()).first()
            if user else None
        )
        if application is None:
            text = "Заявок пока нет. Нажмите «Регистрация» в меню, чтобы оставить заявку."
        else:
            lines = [
                f"Регистрация | Заявка №{application.id}",
                "",
                f"ФИО: {html.escape(application.full_name)}",
                f"Дополнительная информация: {html.escape(application.extra_info) if application.extra_info else '—'}",
                "",
                f"Статус: {APPLICATION_STATUS_LABELS.get(application.status, application.status)}",
            ]
            if application.review_note and application.status in ("rejected", "need_more_info"):
                lines.append(f"Комментарий: {html.escape(application.review_note)}")
            text = "\n".join(lines)
    await _show_page(query, text, page_back_keyboard("Меню"))


__all__ = [
    "router",
    "user_menu",
    "admin_menu",
    "menu_button",
    "client_state",
    "resolve_menu_context",
    "show_main_menu_in_place",
    "page_back_keyboard",
    "main_menu_content",
    "no_details_keyboard",
    "NO_DETAILS_TEXT",
    "answer_main_menu",
    "send_subscription_info",
    "format_subscription_message",
    "server_code",
    "subscription_links",
    "collect_subscription_messages",
    "is_admin_telegram_user",
    "servers_status_text",
    "server_condition",
    "webapp_url",
]
