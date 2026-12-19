import base64
import json

from lumica.services.bulk import (
    CachedSource,
    SourceSnapshot,
    build_bulk,
    encode_bulk,
    normalize_link,
    parse_subscription_payload,
    redact_link,
    redact_url,
)

UUID_A = "11111111-1111-1111-1111-111111111111"
UUID_B = "22222222-2222-2222-2222-222222222222"
BASE = "?type=tcp&security=reality&sni=x.com&pbk=PK&sid=ab&flow=xtls-rprx-vision&fp=chrome"


def vless(uuid, host="a.example.com", port=443, name="A", query=BASE):
    return f"vless://{uuid}@{host}:{port}{query}#{name}"


def test_same_connection_different_name_is_deduplicated():
    r = build_bulk(
        [SourceSnapshot("s1", "p1", (vless(UUID_A, name="One"),)),
         SourceSnapshot("s2", "p1", (vless(UUID_A, name="Two  copy"),))],
        now=100,
    )
    assert len(r.entries) == 1
    assert r.entries[0].source_keys == ("s1", "s2")


def test_different_credentials_are_not_merged():
    r = build_bulk(
        [SourceSnapshot("s1", "p1", (vless(UUID_A), vless(UUID_B)))], now=1
    )
    assert len(r.entries) == 2


def test_different_transport_params_are_not_merged_and_param_order_ignored():
    a = vless(UUID_A, query="?type=tcp&security=reality&sni=x.com")
    b = vless(UUID_A, query="?sni=x.com&security=reality&type=tcp")
    c = vless(UUID_A, query="?type=ws&security=reality&sni=x.com")
    r = build_bulk([SourceSnapshot("s", "p", (a, b, c))], now=1)
    assert len(r.entries) == 2


def test_all_protocol_params_preserved_in_link():
    r = build_bulk([SourceSnapshot("s", "p", (vless(UUID_A),))], now=1)
    link = r.entries[0].link
    for part in ("pbk=PK", "sid=ab", "flow=xtls-rprx-vision", "fp=chrome", "sni=x.com"):
        assert part in link


def test_vmess_name_ignored_in_key():
    def vm(ps):
        data = {"v": "2", "ps": ps, "add": "b.example.com", "port": "443", "id": UUID_A, "net": "ws"}
        return "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()
    r = build_bulk([SourceSnapshot("s", "p", (vm("x"), vm("y")))], now=1)
    assert len(r.entries) == 1


def test_failed_refresh_keeps_servers_as_stale():
    ok = build_bulk([SourceSnapshot("s", "p1", (vless(UUID_A),))], now=1000)
    bad = build_bulk([SourceSnapshot("s", "p1", (), ok=False)], ok.cache, now=2000)
    assert len(bad.entries) == 1 and bad.entries[0].stale
    assert bad.stale_sources == ["s"]
    assert bad.cache["s"].failures == 1
    assert bad.cache["s"].fetched_at == 1000


def test_empty_ok_response_does_not_wipe_source():
    ok = build_bulk([SourceSnapshot("s", "p1", (vless(UUID_A),))], now=1000)
    empty = build_bulk([SourceSnapshot("s", "p1", (), ok=True)], ok.cache, now=1100)
    assert len(empty.entries) == 1 and empty.entries[0].stale


def test_stale_source_dropped_only_after_ttl():
    prev = {"s": CachedSource("p1", (vless(UUID_A),), 0.0, 3)}
    kept = build_bulk([SourceSnapshot("s", "p1", (), ok=False)], prev, now=3600, stale_ttl=7200)
    assert len(kept.entries) == 1
    gone = build_bulk([SourceSnapshot("s", "p1", (), ok=False)], prev, now=9000, stale_ttl=7200)
    assert gone.entries == [] and gone.dropped_sources == ["s"]


def test_successful_refresh_replaces_snapshot_and_picks_up_changes():
    first = build_bulk([SourceSnapshot("s", "p1", (vless(UUID_A),))], now=1)
    second = build_bulk([SourceSnapshot("s", "p1", (vless(UUID_B),))], first.cache, now=2)
    assert [e.stale for e in second.entries] == [False]
    assert UUID_B in second.entries[0].link and UUID_A not in second.entries[0].link


def test_user_isolation_no_shared_state():
    u1 = build_bulk([SourceSnapshot("u1:s", "p", (vless(UUID_A),))], now=1)
    u2 = build_bulk([SourceSnapshot("u2:s", "p", (vless(UUID_B),))], now=1)
    assert UUID_B not in encode_bulk(u1.entries)
    assert u1.cache.keys().isdisjoint(u2.cache.keys())


def test_encode_roundtrip_is_classic_base64_list():
    r = build_bulk([SourceSnapshot("s", "p", (vless(UUID_A), vless(UUID_B, host="c.example.com")))], now=1)
    assert parse_subscription_payload(encode_bulk(r.entries)) == [e.link for e in r.entries]


def test_parse_plain_and_urlsafe_payloads():
    plain = f"{vless(UUID_A)}\n\n{vless(UUID_B)}\ngarbage"
    assert len(parse_subscription_payload(plain)) == 2
    assert len(parse_subscription_payload(base64.urlsafe_b64encode(plain.encode()).decode().rstrip("="))) == 2


def test_unparseable_links_skipped():
    r = build_bulk([SourceSnapshot("s", "p", ("vless://", "nonsense", vless(UUID_A)))], now=1)
    assert len(r.entries) == 1


def test_order_is_stable_by_source_then_link():
    links = (vless(UUID_B, host="z.example.com"), vless(UUID_A, host="a.example.com"))
    r = build_bulk([SourceSnapshot("s", "p", links)], now=1)
    assert [e.host for e in r.entries] == ["z.example.com", "a.example.com"]


def test_redaction_hides_secrets():
    assert "secretsub" not in redact_url("https://panel.example.com:2096/sub/secretsub")
    assert redact_url("https://panel.example.com:2096/sub/secretsub").startswith("https://panel.example.com:2096/sub/")
    out = redact_link(vless(UUID_A))
    assert UUID_A not in out and "a.example.com:443" in out
    assert "vmess://***" == redact_link("vmess://abcdef")
    assert normalize_link("vless://").__class__ is type(None)
