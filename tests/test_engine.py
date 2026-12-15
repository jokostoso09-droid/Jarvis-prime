from jarvis_prime.engine import engine_status, module_catalog


def test_engine_registry_has_unique_module_ids():
    rows = module_catalog()
    keys = [row["key"] for row in rows]
    assert len(keys) == len(set(keys))
    assert len(rows) >= 8


def test_engine_status_reports_module_counts():
    status = engine_status()
    assert status["engine"] == "CORE"
    assert status["modules_total"] == len(status["modules"])
    assert 0 <= status["modules_ready"] <= status["modules_total"]
