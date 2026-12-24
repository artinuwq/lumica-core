"""Подписка в формате «полные конфиги Xray» (массив JSON) для Incy/Happ.

Первым идёт конфиг «Auto»: все серверы пользователя в одном балансировщике leastLoad,
порядок приоритета Lumica задаётся штрафами (`costs`) по позиции сервера; дальше
отдельные конфиги по одному подключению для ручного выбора.
Hysteria2 есть только в ручном выборе: в «Auto» пока не участвует.

Настройки проверок подобраны экспериментально (см. xray-failover-lab): окно в один
замер и интервал 1 с давали самое быстрое и стабильное переключение. Поведение
зависит от версии ядра в клиенте - проверять на реальном Incy/Happ.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Iterable, Sequence

from lumica.services.bulk.builder import BulkEntry
from lumica.services.bulk.xray_outbound import hysteria2_link_to_outbound, vless_link_to_outbound

MAX_COST_RANK = 4  # штраф = 10**(4*rank), потолок 10**16


@dataclass(frozen=True)
class XraySettings:
    probe_url: str = "https://www.gstatic.com/generate_204"
    interval: str = "1s"
    sampling: int = 1
    timeout: str = "3s"
    max_rtt: str = "2s"
    auto_name: str = "🌐 Lumica Auto"
    socks_port: int = 10808
    http_port: int = 10809

    @classmethod
    def from_env(cls) -> "XraySettings":
        env = os.environ.get
        return cls(
            probe_url=env("XRAY_PROBE_URL", cls.probe_url) or cls.probe_url,
            interval=env("XRAY_PROBE_INTERVAL", cls.interval) or cls.interval,
            sampling=max(1, int(env("XRAY_PROBE_SAMPLING", str(cls.sampling)) or cls.sampling)),
            timeout=env("XRAY_PROBE_TIMEOUT", cls.timeout) or cls.timeout,
        )


@dataclass
class XrayBuild:
    configs: list[dict] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)   # причины без credentials
    warnings: list[str] = field(default_factory=list)


AUTO_DESCRIPTION = "Автоматический выбор"


def describe_outbound(outbound: dict) -> str:
    """Короткое описание подключения под именем: «vless xhttp reality»."""
    stream = outbound.get("streamSettings") or {}
    parts = [str(outbound.get("protocol") or ""), str(stream.get("network") or ""), str(stream.get("security") or "")]
    return " ".join(p for p in parts if p and p != "none")


def _inbounds(s: XraySettings) -> list[dict]:
    sniff = {"enabled": True, "destOverride": ["http", "tls"]}
    return [
        {"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": s.socks_port,
         "settings": {"udp": True}, "sniffing": sniff},
        {"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": s.http_port, "sniffing": sniff},
    ]


def _base(remarks: str, description: str, outbounds: list[dict], routing: dict, s: XraySettings) -> dict:
    return {
        "remarks": remarks,
        "meta": {"serverDescription": description},
        "log": {"loglevel": "warning"},
        "inbounds": _inbounds(s),
        "outbounds": outbounds + [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": routing,
        "stats": {},
    }


def server_ranks(entries: Iterable[BulkEntry], plan_order: Sequence[str]) -> dict[str | None, int]:
    """Позиция сервера: по плану Lumica, затем по порядку появления."""
    ranks: dict[str | None, int] = {}
    present = []
    for e in entries:
        if e.server_id not in present:
            present.append(e.server_id)
    for panel_id in plan_order:
        if panel_id in present:
            ranks[panel_id] = len(ranks)
    for server_id in present:
        ranks.setdefault(server_id, len(ranks))
    return ranks


def build_xray_subscription(
    entries: Iterable[BulkEntry],
    plan_order: Sequence[str] = (),
    settings: XraySettings | None = None,
) -> XrayBuild:
    s = settings or XraySettings()
    items = list(entries)
    result = XrayBuild()
    ranks = server_ranks(items, plan_order)
    items.sort(key=lambda e: ranks[e.server_id])   # стабильно: Primary первым

    converted: list[tuple[BulkEntry, int, dict]] = []   # (entry, rank, outbound c тегом srv-R-K)
    counters: dict[int, int] = {}
    singles: list[tuple[BulkEntry, dict]] = []
    for entry in items:
        rank = ranks[entry.server_id]
        if entry.scheme in ("hysteria2", "hy2"):
            single, note = hysteria2_link_to_outbound(entry.link, "proxy")
            if single is None:
                result.skipped.append(f"{entry.name or entry.host}: {note}")
                continue
            if note:
                result.warnings.append(note)
            singles.append((entry, single))
            continue
        k = counters.get(rank, 0)
        outbound, note = vless_link_to_outbound(entry.link, f"srv-{rank}-{k}")
        if outbound is None:
            result.skipped.append(f"{entry.name or entry.host}: {note}")
            continue
        if note:
            result.warnings.append(note)
        counters[rank] = k + 1
        converted.append((entry, rank, outbound))
        single, _ = vless_link_to_outbound(entry.link, "proxy")
        singles.append((entry, single))

    # --- Auto ---
    if converted:
        outbounds = [ob for _, _, ob in converted]
        used_ranks = sorted({rank for _, rank, _ in converted})
        costs = [
            {"regexp": True, "match": f"^srv-{rank}-", "value": 10 ** (4 * min(rank, MAX_COST_RANK))}
            for rank in used_ranks
        ]
        balancer = {
            "tag": "lumica-auto",
            "selector": ["srv-"],
            "strategy": {"type": "leastLoad", "settings": {
                "expected": 1, "maxRTT": s.max_rtt, "tolerance": 0.0, "costs": costs}},
            "fallbackTag": outbounds[0]["tag"],   # пока нет первых результатов проверки - Primary
        }
        routing = {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "inboundTag": ["socks-in", "http-in"], "balancerTag": "lumica-auto"}],
            "balancers": [balancer],
        }
        auto = _base(s.auto_name, AUTO_DESCRIPTION, outbounds, routing, s)
        auto["burstObservatory"] = {
            "subjectSelector": ["srv-"],
            "pingConfig": {"destination": s.probe_url, "interval": s.interval,
                           "sampling": s.sampling, "timeout": s.timeout},
        }
        result.configs.append(auto)

    # --- ручной выбор: по конфигу на подключение, в порядке приоритета ---
    for entry, outbound in singles:
        name = entry.name or entry.host
        routing = {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "inboundTag": ["socks-in", "http-in"], "outboundTag": "proxy"}],
        }
        result.configs.append(_base(name, describe_outbound(outbound), [outbound], routing, s))
    return result
