"""Hysteria2 - в подписке для ручного выбора, но не в «Auto»; флаг Финляндии."""

from lumica.services.bulk.builder import SourceSnapshot, build_bulk
from lumica.services.bulk.naming import flag_emoji
from lumica.services.bulk.xray_config import build_xray_subscription

VLESS = "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?type=tcp&security=tls&sni=a.example.com#v"
HY2 = "hysteria2://secret@b.example.com:443?security=tls&sni=b.example.com&obfs=salamander&obfs-password=pw#h"


def _entries(*links):
    return build_bulk([SourceSnapshot("s", "p", links, True)], now=0).entries


def test_hysteria2_is_manual_only():
    configs = build_xray_subscription(_entries(VLESS, HY2)).configs
    assert [c["remarks"] for c in configs] == ["🌐 Lumica Auto", "v", "h"]
    assert all(o["protocol"] != "hysteria" for o in configs[0]["outbounds"])
    outbound = configs[2]["outbounds"][0]
    assert outbound["settings"] == {"version": 2, "address": "b.example.com", "port": 443}
    assert outbound["streamSettings"]["hysteriaSettings"]["auth"] == "secret"
    assert outbound["streamSettings"]["finalmask"]["udp"][0]["type"] == "salamander"


def test_only_hysteria2_gives_no_auto():
    assert [c["remarks"] for c in build_xray_subscription(_entries(HY2)).configs] == ["h"]


def test_finland_flag():
    assert flag_emoji("fl") == flag_emoji("fi") == "\U0001F1EB\U0001F1EE"
