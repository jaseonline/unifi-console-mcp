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


def test_request_examples_match_their_schemas():
    # Examples are documentation someone may copy, so each must be a body the spec accepts: both the single
    # `example` and every named `examples[*].value`.
    from unifi_console_mcp.registry import _load_spec

    bodies = SpecBodies.get()
    spec = _load_spec(None)
    checked, errors = 0, []
    for path, item in spec["paths"].items():
        for method, op in item.items():
            media = (
                op.get("requestBody", {}).get("content", {}).get("application/json", {}) if isinstance(op, dict) else {}
            )
            if "schema" not in media:
                continue
            samples = [("example", media["example"])] if "example" in media else []
            samples += [(name, ex["value"]) for name, ex in (media.get("examples") or {}).items() if "value" in ex]
            pointer = "/paths/{}/{}/requestBody/content/application~1json/schema".format(
                path.replace("~", "~0").replace("/", "~1"), method
            )
            for name, sample in samples:
                checked += 1
                errors += [
                    f"{op['operationId']} ({name}): {e.message}" for e in bodies._validator(pointer).iter_errors(sample)
                ]
    assert checked >= 32
    assert errors == []


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def test_response_examples_match_their_schemas():
    # Response examples come from sanitised live reads. The server never validates responses, so this is the
    # only check that an example and its schema agree.
    from unifi_console_mcp.registry import _load_spec

    bodies = SpecBodies.get()
    spec = _load_spec(None)
    targets = [
        (f"/components/responses/{_escape(name)}", resp, name)
        for name, resp in spec.get("components", {}).get("responses", {}).items()
    ]
    for path, item in spec["paths"].items():
        for method, op in item.items():
            if not isinstance(op, dict):
                continue
            for code, resp in op.get("responses", {}).items():
                if "$ref" not in resp:
                    targets.append((f"/paths/{_escape(path)}/{method}/responses/{code}", resp, op["operationId"]))
    checked, errors = 0, []
    for base, resp, label in targets:
        media = resp.get("content", {}).get("application/json", {})
        if "schema" not in media:
            continue
        samples = [("example", media["example"])] if "example" in media else []
        samples += [(name, ex["value"]) for name, ex in (media.get("examples") or {}).items() if "value" in ex]
        for name, sample in samples:
            checked += 1
            validator = bodies._validator(f"{base}/content/application~1json/schema")
            errors += [f"{label} ({name}): {e.message}" for e in validator.iter_errors(sample)]
    assert checked >= 27
    assert errors == []
