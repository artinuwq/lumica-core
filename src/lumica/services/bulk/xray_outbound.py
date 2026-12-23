"""Конвертер vless:// ссылки (формат 3x-ui) в Xray outbound.

Поддержано: vless + (tls | reality; none - только для частных адресов) и транспорты tcp/raw (в т.ч. HTTP-заголовок),
ws, grpc, xhttp, httpupgrade. Остальное не конвертируется (возвращается причина без
секретов), чтобы не отдавать клиенту заведомо нерабочий конфиг.
"""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import parse_qsl, unquote, urlsplit

SUPPORTED_NETWORKS = {"tcp", "raw", "ws", "grpc", "xhttp", "httpupgrade"}


def _q(params: dict[str, str], *names: str, default: str = "") -> str:
    for name in names:
        value = params.get(name)
        if value not in (None, ""):
            return value
    return default


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _truthy(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes"}


def _is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback


def _security(params: dict[str, str], security: str) -> dict:
    sni = _q(params, "sni", "serverName")
    fp = _q(params, "fp", "fingerprint")
    if security == "tls":
        tls: dict = {}
        if sni:
            tls["serverName"] = sni
        if fp:
            tls["fingerprint"] = fp
        alpn = _csv(_q(params, "alpn"))
        if alpn:
            tls["alpn"] = alpn
        return {"security": "tls", "tlsSettings": tls}
    reality: dict = {"publicKey": _q(params, "pbk", "publicKey"), "shortId": _q(params, "sid", "shortId")}
    if sni:
        reality["serverName"] = sni
    reality["fingerprint"] = fp or "chrome"
    spx = _q(params, "spx", "spiderX")
    if spx:
        reality["spiderX"] = spx
    pqv = _q(params, "pqv")
    if pqv:
        reality["mldsa65Verify"] = pqv
    return {"security": "reality", "realitySettings": reality}


def _transport(params: dict[str, str], network: str) -> tuple[dict, str | None]:
    path = _q(params, "path")
    host = _q(params, "host")
    if network in ("tcp", "raw"):
        out: dict = {"network": "tcp"}
        if _q(params, "headerType", default="none") == "http":
            request: dict = {"path": _csv(path) or ["/"]}
            if host:
                request["headers"] = {"Host": _csv(host)}
            out["tcpSettings"] = {"header": {"type": "http", "request": request}}
        return out, None
    if network == "ws":
        ws: dict = {"path": path or "/"}
        if host:
            ws["headers"] = {"Host": host}
        return {"network": "ws", "wsSettings": ws}, None
    if network == "httpupgrade":
        hu: dict = {"path": path or "/"}
        if host:
            hu["host"] = host
        return {"network": "httpupgrade", "httpupgradeSettings": hu}, None
    if network == "grpc":
        grpc: dict = {"serviceName": _q(params, "serviceName", "service_name", default=unquote(path).lstrip("/"))}
        authority = _q(params, "authority")
        if authority:
            grpc["authority"] = authority
        if _q(params, "mode") == "multi":
            grpc["multiMode"] = True
        return {"network": "grpc", "grpcSettings": grpc}, None
    # xhttp
    xhttp: dict = {"path": path or "/"}
    if host:
        xhttp["host"] = host
    mode = _q(params, "mode")
    if mode:
        xhttp["mode"] = mode
    extra_raw = _q(params, "extra")
    warning = None
    if extra_raw:
        try:
            extra = json.loads(extra_raw)
            if isinstance(extra, dict):
                xhttp["extra"] = extra
            else:
                warning = "xhttp extra ignored (not an object)"
        except ValueError:
            warning = "xhttp extra ignored (invalid JSON)"
    return {"network": "xhttp", "xhttpSettings": xhttp}, warning


def vless_link_to_outbound(link: str, tag: str) -> tuple[dict | None, str]:
    """(outbound | None, причина/предупреждение). Причина никогда не содержит credentials."""
    raw = str(link or "").strip()
    if not raw.lower().startswith("vless://"):
        scheme = raw.split("://", 1)[0].lower()[:12] if "://" in raw else "?"
        return None, f"unsupported protocol: {scheme}"
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None, "invalid link"
    uuid = unquote(parts.username or "")
    host = parts.hostname or ""
    if not uuid or not host or not port:
        return None, "incomplete link"
    params = {k: v for k, v in parse_qsl(parts.query, keep_blank_values=True)}
    network = _q(params, "type", default="tcp").lower()
    if network not in SUPPORTED_NETWORKS:
        return None, f"unsupported transport: {network}"
    security = _q(params, "security", default="none").lower()
    if security not in ("none", "tls", "reality"):
        return None, f"unsupported security: {security}"
    if security == "reality" and not _q(params, "pbk", "publicKey"):
        return None, "reality without public key"
    # Один отвергнутый ядром outbound делает непригодным весь конфиг Auto, поэтому то, что
    # современный Xray (проверено на 26.11) не принимает, отсекаем заранее.
    if security == "tls" and _truthy(_q(params, "allowInsecure", "insecure")):
        return None, "allowInsecure is not supported by current Xray (use a pinned certificate)"
    if security == "none" and _q(params, "encryption", default="none") == "none" and not _is_private_host(host):
        return None, "vless without TLS/Reality is rejected by current Xray"

    user: dict = {"id": uuid, "encryption": _q(params, "encryption", default="none")}
    flow = _q(params, "flow")
    if flow:
        user["flow"] = flow
    stream, warning = _transport(params, network)
    if security != "none":
        stream.update(_security(params, security))
    outbound = {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
        "streamSettings": stream,
    }
    return outbound, warning or ""


def hysteria2_link_to_outbound(link: str, tag: str) -> tuple[dict | None, str]:
    """hysteria2:// (hy2://) -> Xray outbound. Возвращает то же, что vless_link_to_outbound."""
    try:
        parts = urlsplit(str(link or "").strip())
        port = parts.port
    except ValueError:
        return None, "invalid link"
    # auth в Hysteria2 - вся часть до «@», в том числе вида user:pass
    auth = unquote(parts.netloc.rsplit("@", 1)[0]) if "@" in parts.netloc else ""
    host = parts.hostname or ""
    if not auth or not host or not port:
        return None, "incomplete link"
    params = {k: v for k, v in parse_qsl(parts.query, keep_blank_values=True)}
    if _truthy(_q(params, "allowInsecure", "insecure")):
        return None, "allowInsecure is not supported by current Xray (use a pinned certificate)"
    obfs = _q(params, "obfs").lower()
    if obfs not in ("", "none", "salamander"):
        return None, f"unsupported obfs: {obfs[:20]}"

    tls: dict = {"alpn": _csv(_q(params, "alpn")) or ["h3"]}
    for key, value in (
        ("serverName", _q(params, "sni")),
        ("pinnedPeerCertSha256", _q(params, "pinSHA256")),
        ("verifyPeerCertByName", _q(params, "vcn")),
        ("echConfigList", _q(params, "ech")),
    ):
        if value:
            tls[key] = value
    stream: dict = {
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": tls,
        "hysteriaSettings": {"version": 2, "auth": auth},
    }
    if obfs == "salamander":
        password = _q(params, "obfs-password")
        if not password:
            return None, "salamander without password"
        stream["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": password}}]}
    outbound = {
        "tag": tag,
        "protocol": "hysteria",
        "settings": {"version": 2, "address": host, "port": port},
        "streamSettings": stream,
    }
    return outbound, "hysteria2 port hopping ignored" if _q(params, "mport") else ""

