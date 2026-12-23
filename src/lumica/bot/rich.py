"""Rich-сообщения Telegram (Bot API 10.1+): ссылки подписки в сворачиваемых блоках."""

from __future__ import annotations

import logging
import re

from aiogram import types
from aiogram.exceptions import TelegramBadRequest, TelegramNotFound
from aiogram.methods import TelegramMethod

logger = logging.getLogger(__name__)

# «Заголовок:» и цитата под ним в обычном HTML-тексте подписки
_QUOTED = re.compile(r"([^\n]+):\n<blockquote>(.*?)</blockquote>", re.S)


class SendRichMessage(TelegramMethod[types.Message]):
    """sendRichMessage: в aiogram 3.13 этого метода ещё нет."""

    __returning__ = types.Message
    __api_method__ = "sendRichMessage"

    chat_id: int
    rich_message: dict[str, str]
    message_thread_id: int | None = None


def _paragraphs(text: str) -> str:
    return "".join(f"<p>{line}</p>" for line in text.split("\n") if line.strip())


_TITLES = ("Ваша подписка", "Подписка участника группы")
_GAP = "<p>&nbsp;</p>"  # небольшой пробел между разделами


def to_rich_html(text: str) -> str | None:
    """Каждую пару «заголовок + цитата» превращает в свёрнутый блок <details>.
    None, если сворачивать нечего."""
    parts = _QUOTED.split(text)  # [текст, заголовок, цитата, текст, ...]
    if len(parts) == 1:
        return None
    head, _, rest = parts[0].partition("\n")
    if head in _TITLES:
        out = [f"<h3>{head}</h3>", _paragraphs(rest), _GAP]
    else:
        out = [_paragraphs(parts[0]), _GAP]
    for title, body, tail in zip(parts[1::3], parts[2::3], parts[3::3]):
        out.append(f"<details><summary>{title}</summary>{_paragraphs(body)}</details>")
        if title.startswith("🔗") and len(parts) > 4:
            out.append(_GAP)  # после мульти-подписки, перед остальными
        out.append(_paragraphs(tail))
    return "".join(out)


async def answer_collapsible(message: types.Message, text: str) -> None:
    """Отправляет подписку со свёрнутыми ссылками; если Telegram не принял - обычным HTML."""
    rich = to_rich_html(text)
    if rich:
        try:
            await message.bot(SendRichMessage(
                chat_id=message.chat.id,
                rich_message={"html": rich},
                message_thread_id=message.message_thread_id if message.is_topic_message else None,
            ))
            return
        except (TelegramBadRequest, TelegramNotFound) as exc:
            logger.warning("sendRichMessage failed, falling back to HTML: %s", exc)
    head, newline, rest = text.partition("\n")
    if head in _TITLES:  # в обычном HTML заголовков нет - выделяем жирным
        text = f"<b>{head}</b>{newline}{rest}"
    await message.answer(text, parse_mode="HTML")
