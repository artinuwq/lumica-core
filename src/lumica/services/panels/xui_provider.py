from __future__ import annotations

import json
from typing import Any

from lumica.domain.models import Panel, PanelInbound
from lumica.integrations.xui_client import XUIClient
from .provider import PanelProvider


def _extract_clients_from_settings(protocol: str | None, settings: Any) -> list[dict]:
    payload = settings if isinstance(settings, dict) else {}
    protocol_raw = (protocol or "").strip().lower()
    normalized_protocol = "mixed" if protocol_raw in {"mixed", "http", "socks", "socks5"} else protocol_raw

    def _as_list(value):
        if isinstance(value, list):
            return value
        if isinstance(value, dict):
            return [value]
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except ValueError:
                return []
            if isinstance(parsed, list):
                return parsed
            if isinstance(parsed, dict):
                return [parsed]
        return []

    source = [*_as_list(payload.get("clients")), *_as_list(payload.get("accounts"))]
    clients: list[dict] = []
    for item in source:
        if not isinstance(item, dict):
            continue
        identifier = item.get("id") or item.get("email") or item.get("username") or item.get("user")
        identifier = str(identifier).strip() if identifier is not None else ""
        if not identifier:
            continue
        label = item.get("email") or item.get("remark") or item.get("username") or item.get("user") or identifier
        secret = item.get("password") or item.get("pass")
        sub_id = item.get("subId") or item.get("subid")
        clients.append(
            {
                "identifier": identifier,
                "label": str(label),
                "secret": secret if isinstance(secret, str) else None,
                "sub_id": str(sub_id) if sub_id is not None else None,
                "protocol": normalized_protocol,
                "raw": item,
            }
        )
    return clients


def _api_object(payload: Any) -> Any:
    if isinstance(payload, dict):
        if "obj" in payload:
            return payload.get("obj")
        if "data" in payload:
            return payload.get("data")
    return payload


class XuiProvider(PanelProvider):
    provider_name = "3xui"

    def _client(self, panel: Panel, auth: dict) -> XUIClient:
        username = str(auth.get("username") or auth.get("login") or "").strip() or None
        password = str(auth.get("password") or "").strip() or None
        token = str(auth.get("token") or auth.get("api_token") or "").strip() or None
        if panel.auth_type == "api_token":
            if not token:
                raise RuntimeError("API token is required for this panel")
            return XUIClient(
                base_url=panel.base_url,
                token=token,
                token_header=str(auth.get("token_header") or "Authorization"),
                token_prefix=str(auth.get("token_prefix") or "Bearer"),
            )
        return XUIClient(base_url=panel.base_url, username=username, password=password)

    def health_check(self, panel: Panel, auth: dict) -> dict:
        client = self._client(panel, auth)
        inbounds = client.get_inbounds()
        return {
            "ok": True,
            "version": None,
            "inbounds_count": len(inbounds),
        }

    def sub_settings(self, panel: Panel, auth: dict) -> dict[str, Any]:
        return self._client(panel, auth).get_sub_settings()

    def monitoring_snapshot(self, panel: Panel, auth: dict) -> dict[str, Any]:
        client = self._client(panel, auth)
        try:
            status = _api_object(client.get_status())
        except Exception:
            status = None
        snapshot: dict[str, Any] = {"status": status}
        xray = status.get("xray") if isinstance(status, dict) else None
        snapshot["xray_version"] = xray.get("version") if isinstance(xray, dict) else None
        snapshot["panel_version"] = status.get("panelVersion") if isinstance(status, dict) else None
        for key, getter in (
            ("online_clients", client.get_online_clients),
            ("update_status", client.get_update_status),
            ("xray_observatory", client.get_xray_observatory),
        ):
            try:
                snapshot[key] = _api_object(getter())
            except Exception:
                snapshot[key] = None
        return snapshot

    def online_clients(self, panel: Panel, auth: dict) -> list[str]:
        rows = _api_object(self._client(panel, auth).get_online_clients())
        return [str(name) for name in rows] if isinstance(rows, list) else []

    def last_online(self, panel: Panel, auth: dict) -> dict[str, int]:
        rows = _api_object(self._client(panel, auth).clients_last_online())
        if not isinstance(rows, dict):
            return {}
        return {str(name): int(ms) for name, ms in rows.items() if isinstance(ms, (int, float)) and ms > 0}

    def list_inbounds(self, panel: Panel, auth: dict) -> list[dict]:
        return self._client(panel, auth).get_inbounds()

    def list_clients(self, panel: Panel, inbound: PanelInbound, auth: dict) -> list[dict]:
        return _extract_clients_from_settings(inbound.protocol, inbound.settings)

    def create_client(self, panel: Panel, inbound: PanelInbound, payload: dict, auth: dict) -> dict:
        inbound_id = int(inbound.external_inbound_id)
        return self._client(panel, auth).add_client(inbound_id, payload)

    def update_client(self, panel: Panel, client_id: str, payload: dict, auth: dict) -> dict:
        inbound_id = payload.get("inbound_id")
        if inbound_id is None:
            raise RuntimeError("inbound_id is required for XUI update_client")
        enabled = bool(payload.get("enabled", False))
        ok = self._client(panel, auth).set_client_enabled(int(inbound_id), str(client_id), enabled)
        return {"ok": bool(ok)}

    def delete_client(self, panel: Panel, client_id: str, auth: dict) -> dict:
        # 3x-ui delete/disable requires inbound id, so client_id is encoded as "<inbound_id>:<identifier>".
        raw = str(client_id or "").strip()
        if ":" not in raw:
            raise RuntimeError("client_id must be '<inbound_id>:<identifier>' for XUI delete_client")
        inbound_part, identifier = raw.split(":", 1)
        ok = self._client(panel, auth).disable_client(int(inbound_part), identifier)
        return {"ok": bool(ok)}

    # --- Clients API (/panel/api/clients/*): клиент как первоклассная сущность ---

    def _normalize_panel_client(self, item: Any) -> dict:
        if not isinstance(item, dict):
            return {}
        raw_inbound_ids = item.get("inboundIds") or []
        if not isinstance(raw_inbound_ids, list):
            raw_inbound_ids = [raw_inbound_ids]
        inbound_ids: list[int] = []
        for value in raw_inbound_ids:
            try:
                inbound_ids.append(int(value))
            except (TypeError, ValueError):
                continue
        sub_id = item.get("subId") or item.get("subid")
        tg_id = item.get("tgId") or item.get("tg_id")
        expiry = item.get("expiryTime")
        total_gb = item.get("totalGB")
        return {
            "email": str(item.get("email") or "").strip(),
            "sub_id": str(sub_id) if sub_id not in (None, "") else None,
            "tg_id": str(tg_id) if tg_id not in (None, "", 0, "0") else None,
            "inbound_ids": inbound_ids,
            "enable": bool(item.get("enable", True)),
            "expiry_time": int(expiry) if isinstance(expiry, (int, float)) else None,
            "total_gb": int(total_gb) if isinstance(total_gb, (int, float)) else None,
            "limit_ip": int(item.get("limitIp") or 0),
            "comment": str(item.get("comment") or "") or None,
            "raw": item,
        }

    def _unwrap_clients_payload(self, payload: Any) -> Any:
        if isinstance(payload, dict):
            for key in ("obj", "data", "result"):
                if key in payload:
                    return payload.get(key)
        return payload

    def list_panel_clients(self, panel: Panel, auth: dict, inbound_id: int | None = None) -> list[dict]:
        payload = self._client(panel, auth).clients_list(inbound_id=inbound_id)
        rows = self._unwrap_clients_payload(payload)
        if not isinstance(rows, list):
            rows = []
        return [self._normalize_panel_client(item) for item in rows if item.get("email")]

    def list_client_hwids(self, panel: Panel, auth: dict, email: str) -> list[dict]:
        payload = self._client(panel, auth).client_hwids(email)
        rows = self._unwrap_clients_payload(payload)
        return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []

    def delete_client_hwid(self, panel: Panel, auth: dict, email: str, hwid_id: int) -> None:
        self._client(panel, auth).delete_client_hwid(email, hwid_id)

    def get_panel_client(self, panel: Panel, auth: dict, email: str) -> dict | None:
        wanted = str(email or "").strip()
        found: dict | None = None
        get_error: Exception | None = None
        try:
            payload = self._client(panel, auth).clients_get(wanted)
            obj = self._unwrap_clients_payload(payload)
            # 3x-ui clients/get/{email} returns obj as a list with one client object.
            if isinstance(obj, list):
                obj = obj[0] if obj else None
            # Some 3x-ui versions wrap the client: {"client": {...}}.
            if isinstance(obj, dict) and not obj.get("email") and isinstance(obj.get("client"), dict):
                obj = obj["client"]
            if isinstance(obj, dict) and obj.get("email"):
                found = self._normalize_panel_client(obj)
        except Exception as exc:  # fall back to the list endpoint below
            get_error = exc

        # clients/get может не находить клиента (другой регистр/формат email,
        # отличия версий 3x-ui), хотя clients/list его возвращает - именно из
        # списка пользователь выбирает клиента. Ищем в списке без учёта регистра
        # и дополняем inbound_ids, если get их не вернул.
        if found is None or not found.get("inbound_ids"):
            try:
                rows = self.list_panel_clients(panel, auth)
            except Exception:
                if found is not None:
                    return found
                if get_error is not None:
                    raise get_error
                return None
            for row in rows:
                if str(row.get("email") or "").strip().lower() == wanted.lower():
                    if found is None:
                        return row
                    found["inbound_ids"] = row.get("inbound_ids") or []
                    if not found.get("sub_id"):
                        found["sub_id"] = row.get("sub_id")
                    return found
            if found is None and get_error is not None:
                raise get_error
        return found

    def get_panel_client_links(self, panel: Panel, auth: dict, email: str) -> list[str]:
        payload = self._client(panel, auth).clients_links(email)
        obj = self._unwrap_clients_payload(payload)
        if isinstance(obj, list):
            return [str(item) for item in obj if item]
        return []

    def get_panel_client_sub_links(self, panel: Panel, auth: dict, sub_id: str) -> list[str]:
        payload = self._client(panel, auth).clients_sub_links(sub_id)
        obj = self._unwrap_clients_payload(payload)
        if isinstance(obj, list):
            return [str(item) for item in obj if item]
        return []

    def create_panel_client(self, panel: Panel, auth: dict, client: dict, inbound_ids: list[int]) -> dict:
        payload = self._client(panel, auth).clients_add(client, inbound_ids)
        return payload if isinstance(payload, dict) else {"ok": True}

    def update_panel_client(
        self,
        panel: Panel,
        auth: dict,
        email: str,
        client: dict,
        inbound_ids: list[int] | None = None,
    ) -> dict:
        payload = self._client(panel, auth).clients_update(email, client, inbound_ids)
        return payload if isinstance(payload, dict) else {"ok": True}

    def delete_panel_client(self, panel: Panel, auth: dict, email: str) -> dict:
        payload = self._client(panel, auth).clients_del(email)
        return payload if isinstance(payload, dict) else {"ok": True}

