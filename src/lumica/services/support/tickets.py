"""Обращения, сообщения и вложения."""

from __future__ import annotations

import os
import secrets
import smtplib
import threading
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from lumica.domain.models import SupportAttachment, SupportMessage, SupportTicket
from lumica.infra import db as infra_db

STATUSES = ("unverified", "open", "in_progress", "waiting_user", "resolved", "closed")
PRIORITIES = ("low", "normal", "high", "urgent")
MAX_FILES = 3
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_BODY = 8000
_IMAGES = {".png": (b"\x89PNG", "image/png"), ".jpg": (b"\xff\xd8\xff", "image/jpeg"),
           ".jpeg": (b"\xff\xd8\xff", "image/jpeg"), ".webp": (b"RIFF", "image/webp")}
_TEXT = {".txt", ".log"}


class TicketError(ValueError):
    """Текст ошибки показывается пользователю."""


def upload_dir() -> Path:
    return Path(os.getenv("SUPPORT_UPLOAD_DIR") or infra_db.DATABASE_DIR / "support_uploads")


def clean(value, limit: int) -> str:
    return str(value or "").strip()[:limit]


def _read_files(files) -> list[tuple[str, str, bytes]]:
    files = [f for f in files if f and f.filename]
    if len(files) > MAX_FILES:
        raise TicketError(f"Можно приложить не больше {MAX_FILES} файлов")
    result = []
    for item in files:
        name = item.filename.replace("\\", "/").rsplit("/", 1)[-1][-120:]
        suffix = Path(name).suffix.lower()
        data = item.stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise TicketError("Файл больше 5 МБ")
        if suffix in _IMAGES and data.startswith(_IMAGES[suffix][0]):
            result.append((name, _IMAGES[suffix][1], data))
        elif suffix in _TEXT and b"\x00" not in data:
            result.append((name, "text/plain; charset=utf-8", data))
        else:
            raise TicketError("Подходят только PNG, JPG, WEBP, TXT и LOG")
    return result


def add_message(db, ticket: SupportTicket, body: str, author_type: str, author_id: int | None, files=()) -> None:
    body = clean(body, MAX_BODY)
    prepared = _read_files(files)  # проверяем всё до записи на диск
    if not body and not prepared:
        raise TicketError("Напишите сообщение или приложите файл")
    if ticket.status == "closed" and author_type != "admin":
        raise TicketError("Обращение закрыто. Создайте новое")
    message = SupportMessage(ticket_id=ticket.id, author_type=author_type, author_user_id=author_id, body=body)
    db.add(message)
    db.flush()
    folder = upload_dir()
    for name, content_type, data in prepared:
        folder.mkdir(parents=True, exist_ok=True)
        storage = secrets.token_hex(16)
        (folder / storage).write_bytes(data)
        db.add(SupportAttachment(message_id=message.id, filename=name, content_type=content_type,
                                 size=len(data), storage_name=storage))
    if author_type == "admin":
        ticket.status = "waiting_user"
    elif ticket.status in ("waiting_user", "resolved"):
        ticket.status = "open"
    ticket.updated_at = datetime.now(timezone.utc)


def create_ticket(db, form, files, *, user_id: int | None) -> SupportTicket:
    description = clean(form.get("description"), MAX_BODY)
    if not description:
        raise TicketError("Опишите проблему")
    ticket = SupportTicket(
        user_id=user_id,
        subject=clean(form.get("subject"), 120) or description.splitlines()[0][:80],
        device=clean(form.get("device"), 120) or None,
        status="open",
    )
    if user_id is None:
        name, email = clean(form.get("name"), 120), clean(form.get("email"), 200)
        if not name:
            raise TicketError("Укажите имя")
        if "@" not in email[1:-1] or any(c.isspace() for c in email):
            raise TicketError("Укажите email для ответа")
        ticket.is_guest, ticket.status = True, "unverified"
        ticket.guest_name, ticket.guest_email = name, email
        ticket.guest_telegram = clean(form.get("telegram"), 64) or None
    db.add(ticket)
    db.flush()
    add_message(db, ticket, description, "user" if user_id else "guest", user_id, files)
    return ticket


def number(ticket: SupportTicket) -> str:
    return f"LS-{ticket.id:06d}"


def parse_number(value: str) -> int | None:
    raw = str(value or "").strip().upper().removeprefix("LS-")
    return int(raw) if raw.isdigit() and len(raw) <= 12 else None


def summary(ticket: SupportTicket) -> dict:
    return {
        "id": ticket.id, "number": number(ticket), "subject": ticket.subject, "status": ticket.status,
        "priority": ticket.priority, "is_guest": bool(ticket.is_guest), "user_id": ticket.user_id,
        "updated_at": ticket.updated_at.isoformat() if ticket.updated_at else None,
    }


def detail(db, ticket: SupportTicket, *, for_admin: bool = False) -> dict:
    messages = db.query(SupportMessage).filter_by(ticket_id=ticket.id).order_by(SupportMessage.id).all()
    attachments: dict[int, list] = {}
    ids = [m.id for m in messages]
    for row in db.query(SupportAttachment).filter(SupportAttachment.message_id.in_(ids)).order_by(SupportAttachment.id):
        attachments.setdefault(row.message_id, []).append({"id": row.id, "filename": row.filename, "size": row.size})
    data = summary(ticket)
    data["device"] = ticket.device
    data["messages"] = [
        {"author": m.author_type, "body": m.body, "attachments": attachments.get(m.id, []),
         "created_at": m.created_at.isoformat() if m.created_at else None}
        for m in messages
    ]
    if for_admin and ticket.is_guest:
        data["guest"] = {"name": ticket.guest_name, "email": ticket.guest_email, "telegram": ticket.guest_telegram}
    return data


def notify_guest(ticket: SupportTicket, site_url: str) -> None:
    """Письмо о новом ответе, если настроен SMTP. Секретный код в письмо не включается."""
    host = os.getenv("SUPPORT_SMTP_HOST", "").strip()
    if not host or not ticket.is_guest or not ticket.guest_email:
        return
    mail = EmailMessage()
    mail["Subject"] = f"Lumica: ответ по обращению {number(ticket)}"
    mail["From"] = os.getenv("SUPPORT_SMTP_FROM") or os.getenv("SUPPORT_SMTP_USER", "")
    mail["To"] = ticket.guest_email
    mail.set_content(f"Поддержка ответила на обращение {number(ticket)}.\n"
                     f"Откройте сайт и введите номер и код доступа: {site_url}/login")

    def send() -> None:
        try:
            with smtplib.SMTP(host, int(os.getenv("SUPPORT_SMTP_PORT", "587")), timeout=15) as smtp:
                smtp.starttls()
                if os.getenv("SUPPORT_SMTP_USER"):
                    smtp.login(os.environ["SUPPORT_SMTP_USER"], os.getenv("SUPPORT_SMTP_PASSWORD", ""))
                smtp.send_message(mail)
        except (OSError, smtplib.SMTPException):
            import logging
            logging.getLogger(__name__).warning("support: email was not sent", exc_info=True)

    threading.Thread(target=send, daemon=True).start()
