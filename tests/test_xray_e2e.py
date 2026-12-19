"""Сквозная проверка на живом ядре: конфиг Auto из генератора + 3 настоящих Xray-сервера.

Медленный (до нескольких минут), включается: XRAY_BIN=/path/to/xray XRAY_E2E=1 pytest ...
"""

import http.client
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import threading
import time

import pytest

from lumica.services.bulk import SourceSnapshot, build_bulk
from lumica.services.bulk.xray_config import XraySettings, build_xray_subscription

XRAY = os.environ.get("XRAY_BIN") or shutil.which("xray")
pytestmark = pytest.mark.skipif(not XRAY or os.environ.get("XRAY_E2E") != "1",
                                reason="нужны XRAY_BIN и XRAY_E2E=1")
U = "11111111-1111-1111-1111-111111111111"
NAMES = {"127.0.0.2": "srv1", "127.0.0.3": "srv2", "127.0.0.4": "srv3"}


class _Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"" if self.path.startswith("/generate_204") else self.client_address[0].encode()
        self.send_response(204 if not body else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _server_cfg(i):
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": 20000 + i, "protocol": "vless",
                      "settings": {"clients": [{"id": U}], "decryption": "none"},
                      "streamSettings": {"network": "tcp"}}],
        # в Xray 26 freedom по умолчанию блокирует loopback/private цели - в тесте это разрешаем
        "outbounds": [{"protocol": "freedom", "sendThrough": f"127.0.0.{i + 1}",
                       "settings": {"finalRules": [{"action": "allow"}]}}],
    }


def _who():
    try:
        c = http.client.HTTPConnection("127.0.0.1", 10809, timeout=2)
        c.request("GET", "http://127.0.0.1:19000/who", headers={"Connection": "close"})
        r = c.getresponse()
        body = r.read().decode().strip()
        c.close()
        return NAMES.get(body, body) if r.status == 200 else None
    except Exception:
        return None


def _until(want, timeout):
    t0 = time.time()
    streak = 0
    while time.time() - t0 < timeout:
        streak = streak + 1 if _who() == want else 0
        if streak >= 3:
            return time.time() - t0
        time.sleep(0.3)
    return None


def test_auto_config_selects_by_priority_and_fails_over(tmp_path):
    target = _Srv(("127.0.0.1", 19000), _Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    procs = {}

    def start_server(i):
        path = tmp_path / f"s{i}.json"
        path.write_text(json.dumps(_server_cfg(i)))
        procs[i] = subprocess.Popen([XRAY, "run", "-config", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)

    def kill_server(i):
        procs.pop(i).kill()

    try:
        for i in (1, 2, 3):
            start_server(i)
        links = [f"vless://{U}@127.0.0.1:{20000 + i}?type=tcp&security=none#srv{i}" for i in (1, 2, 3)]
        entries = build_bulk([SourceSnapshot(f"s{i}", f"p{i}", (links[i - 1],)) for i in (1, 2, 3)], now=1).entries
        settings = XraySettings(probe_url="http://127.0.0.1:19000/generate_204", interval="1s", sampling=1, timeout="3s")
        build = build_xray_subscription(entries, ["p1", "p2", "p3"], settings)
        assert build.skipped == [] and len(build.configs) == 4
        (tmp_path / "client.json").write_text(json.dumps(build.configs[0]))
        procs["client"] = subprocess.Popen([XRAY, "run", "-config", str(tmp_path / "client.json")],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(5)

        assert [_who() for _ in range(8)] == ["srv1"] * 8, "при живом Primary трафик должен идти на него"
        kill_server(1)
        assert _until("srv2", 60) is not None, "после отказа Primary трафик должен уйти на Fallback 1"
        kill_server(2)
        assert _until("srv3", 60) is not None, "после отказа Fallback 1 - на Fallback 2"
        start_server(1)
        assert _until("srv1", 60) is not None, "после восстановления Primary трафик возвращается на него"
    finally:
        for p in procs.values():
            p.kill()
        target.shutdown()
