"""Bulk-подписка: объединение подписок пользователя в одну виртуальную."""

from lumica.services.bulk.builder import (
    BulkEntry,
    BulkResult,
    CachedSource,
    SourceSnapshot,
    apply_priority,
    build_bulk,
    encode_bulk,
)
from lumica.services.bulk.normalize import (
    NormalizedLink,
    decode_subscription_payload,
    normalize_link,
    parse_subscription_payload,
)
from lumica.services.bulk.redact import redact_link, redact_url

__all__ = [
    "BulkEntry",
    "BulkResult",
    "CachedSource",
    "NormalizedLink",
    "SourceSnapshot",
    "apply_priority",
    "build_bulk",
    "decode_subscription_payload",
    "encode_bulk",
    "normalize_link",
    "parse_subscription_payload",
    "redact_link",
    "redact_url",
]
