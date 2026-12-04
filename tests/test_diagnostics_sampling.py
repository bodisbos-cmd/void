import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.extended as extended


def _sample(latency, ok=True, origin="server_public_endpoint_round_trip"):
    return {
        "key": "ws",
        "label": "WebSocket",
        "enabled": True,
        "route_latency_ms": latency,
        "latency_ms": latency,
        "route_ok": ok,
        "listener_ok": True,
        "status": "route_reachable_tunnel_unverified" if ok else "gateway_error",
        "measurement_type": origin,
        "http_status": 101 if ok else 502,
        "tunnel_tested": False,
    }


def test_route_probe_uses_median_and_reports_jitter_and_loss(monkeypatch):
    values = iter([_sample(100), _sample(50), _sample(150)])
    monkeypatch.setattr(extended, "_probe_profile_once", lambda profile, base_url=None: next(values))
    result = extended._probe_profile({"key": "ws", "enabled": True}, "https://panel.example")

    assert result["route_ok"] is True
    assert result["latency_ms"] == 100
    assert result["average_latency_ms"] == 100
    assert result["min_latency_ms"] == 50
    assert result["max_latency_ms"] == 150
    assert result["jitter_ms"] == 75
    assert result["sample_count"] == 3
    assert result["successful_samples"] == 3
    assert result["sample_loss_percent"] == 0
    assert result["measurement_type"] == "server_public_endpoint_round_trip"
    assert result["tunnel_tested"] is False


def test_route_probe_requires_two_successful_samples_and_keeps_failure_ratio(monkeypatch):
    values = iter([_sample(90), _sample(120, False), _sample(110)])
    monkeypatch.setattr(extended, "_probe_profile_once", lambda profile, base_url=None: next(values))
    result = extended._probe_profile({"key": "ws", "enabled": True})

    assert result["route_ok"] is True
    assert result["successful_samples"] == 2
    assert result["sample_loss_percent"] == 33.3
    assert result["latency_ms"] == 100
    assert result["tunnel_tested"] is False


def test_route_probe_does_not_publish_latency_without_successful_samples(monkeypatch):
    values = iter([_sample(500, False), _sample(600, False), _sample(700, False)])
    monkeypatch.setattr(extended, "_probe_profile_once", lambda profile, base_url=None: next(values))
    result = extended._probe_profile({"key": "ws", "enabled": True})

    assert result["route_ok"] is False
    assert result["latency_ms"] is None
    assert result["successful_samples"] == 0
    assert result["sample_loss_percent"] == 100
    assert result["status"] == "gateway_error"


def test_route_probe_uses_true_even_sample_median(monkeypatch):
    values = iter([_sample(100), _sample(200), _sample(120), _sample(140)])
    monkeypatch.setattr(extended, "_probe_profile_once", lambda profile, base_url=None: next(values))
    result = extended._probe_profile({"key": "ws", "enabled": True}, sample_count=4)
    assert result["latency_ms"] == 130


def test_raw_tcp_probe_never_reports_local_listener_time_as_ping(monkeypatch):
    calls = []

    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self, exc_type, exc, tb): return False

    def fake_connect(address, timeout):
        calls.append((address, timeout))
        return FakeSocket()

    monkeypatch.setattr(extended.socket, "create_connection", fake_connect)
    result = extended._probe_profile_once({
        "key": "reality",
        "label": "REALITY TCP",
        "path": "",
        "port": 10014,
        "network": "raw",
        "tcp_proxy_domain": "public.proxy.example",
        "tcp_proxy_port": 23456,
        "enabled": True,
    })
    assert calls == [
        (("127.0.0.1", 10014), 0.6),
        (("public.proxy.example", 23456), 2.5),
    ]
    assert result["measurement_type"] == "server_public_tcp_proxy_connect"
    assert result["route_ok"] is True
    assert result["latency_ms"] == result["route_latency_ms"]


def test_raw_tcp_probe_keeps_latency_unknown_without_public_proxy(monkeypatch):
    class FakeSocket:
        def __enter__(self): return self
        def __exit__(self, exc_type, exc, tb): return False

    monkeypatch.setattr(extended.socket, "create_connection", lambda *args, **kwargs: FakeSocket())
    result = extended._probe_profile_once({
        "key": "reality",
        "label": "REALITY TCP",
        "path": "",
        "port": 10014,
        "network": "raw",
        "enabled": True,
    })
    assert result["listener_ok"] is True
    assert result["latency_ms"] is None
    assert result["route_latency_ms"] is None
    assert result["route_ok"] is False
    assert result["status"] == "latency_unavailable"
