import pytest

from analyzer import analytics


def test_invalid_dynamic_field_never_queries(monkeypatch):
    monkeypatch.setattr(analytics, "_query", lambda *args: pytest.fail("query should not run"))
    with pytest.raises(ValueError):
        analytics.top_ips("some_column; DROP TABLE packets")


def test_filters_parameterize_values(monkeypatch):
    captured = {}
    monkeypatch.setattr(analytics, "_query", lambda sql, params: captured.update(sql=sql, params=params) or [])
    analytics.packet_records(session_id=4, protocol="tcp", ip="192.0.2.1")
    assert "session_id = %s" in captured["sql"]
    assert "192.0.2.1" not in captured["sql"]
    assert captured["params"] == (4, "TCP", "192.0.2.1", "192.0.2.1")
