"""The conftest check that every request body a fake console receives matches its requestBody schema in openapi.yaml."""

from __future__ import annotations

import json

import httpx
from conftest import SpecBodies

BASE = "https://console.test/proxy/network/v2/api/site/default"


def _req(method: str, url: str, body) -> httpx.Request:
    return httpx.Request(method, url, content=json.dumps(body).encode(), headers={"content-type": "application/json"})


def test_valid_body_passes():
    body = {
        "before_predefined_ids": ["a", "b"],
        "after_predefined_ids": [],
        "source_zone_id": "z1",
        "destination_zone_id": "z2",
    }
    assert SpecBodies.get().errors(_req("PUT", f"{BASE}/firewall-policies/batch-reorder", body)) == []


def test_missing_and_wrong_fields_are_reported():
    errors = SpecBodies.get().errors(
        _req("PUT", f"{BASE}/firewall-policies/batch-reorder", {"before_predefined_ids": "a"})
    )
    text = "\n".join(errors)
    assert "is not of type 'array'" in text
    assert "'source_zone_id' is a required property" in text


def test_nested_refs_resolve():
    rule = {"name": "x", "objective": "SLOW", "schedule": {"mode": "ALWAYS"}}
    errors = SpecBodies.get().errors(_req("POST", f"{BASE}/qos-rules", rule))
    assert any("objective" in e and "SLOW" in e for e in errors)


def test_literal_path_beats_placeholder():
    # batch-delete is a literal segment; it must not be taken for qos-rules/{id}
    assert SpecBodies.get().errors(_req("POST", f"{BASE}/qos-rules/batch-delete", ["id1"])) == []


def test_get_and_unknown_paths_are_ignored():
    assert SpecBodies.get().errors(httpx.Request("GET", f"{BASE}/qos-rules")) == []
    assert SpecBodies.get().errors(_req("POST", "https://console.test/nowhere", {"a": 1})) == []
