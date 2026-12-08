from __future__ import annotations

import base64
import functools
import json
import os
import time

import httpx
import pytest

from unifi_console_mcp.config import Settings


class SpecBodies:
    """Validates request bodies against the spec's requestBody schemas, so the spec stays true to what the tools send."""

    _instance: SpecBodies | None = None

    def __init__(self) -> None:
        import re

        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012

        from unifi_console_mcp.registry import _load_spec

        spec = _load_spec(None)
        registry = Registry().with_resource("urn:spec", Resource(contents=spec, specification=DRAFT202012))
        self.routes: list[tuple[str, re.Pattern[str], int, str]] = []
        for path, item in spec["paths"].items():
            for method, op in item.items():
                if not isinstance(op, dict) or "requestBody" not in op:
                    continue
                if "schema" not in op["requestBody"].get("content", {}).get("application/json", {}):
                    continue
                pointer = "/paths/{}/{}/requestBody/content/application~1json/schema".format(
                    path.replace("~", "~0").replace("/", "~1"), method
                )
                pattern = re.compile("^" + re.sub(r"\{[^}]+\}", "[^/]+", path) + "$")
                self.routes.append((method.upper(), pattern, path.count("{"), pointer))

        @functools.cache
        def validator(pointer: str) -> Draft202012Validator:
            return Draft202012Validator({"$ref": "urn:spec#" + pointer}, registry=registry)

        self._validator = validator

    @classmethod
    def get(cls) -> SpecBodies:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def errors(self, request: httpx.Request) -> list[str]:
        if request.method == "GET" or not request.content:
            return []
        try:
            body = json.loads(request.content)
        except ValueError:
            return []
        hits = [r for r in self.routes if r[0] == request.method and r[1].match(request.url.path)]
        if not hits:
            return []
        pointer = min(hits, key=lambda r: r[2])[3]  # a literal segment beats a {placeholder}
        return [
            f"{request.method} {request.url.path}: {'/'.join(map(str, e.absolute_path)) or '(body)'}: {e.message}"
            for e in self._validator(pointer).iter_errors(body)
        ]


def make_jwt(lifetime: int = 3600) -> str:
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    now = int(time.time())
    return f"{enc({'alg': 'HS256'})}.{enc({'iat': now, 'exp': now + lifetime, 'csrfToken': 'csrf-jwt'})}.sig"


class FakeConsole:
    """Just enough of a UniFi OS console to exercise the client and tools."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.login_status = 200
        self.logins = 0
        self.expire_next = False
        self.csrf = "csrf-1"
        self.routes: dict[tuple[str, str], object] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/api/auth/login":
            self.logins += 1
            if self.login_status != 200:
                return httpx.Response(self.login_status, json={"message": "no"})
            return httpx.Response(
                200,
                json={"ok": True},
                headers={"set-cookie": f"TOKEN={make_jwt()}; Path=/; HttpOnly", "x-csrf-token": self.csrf},
            )
        if "TOKEN" not in (request.headers.get("cookie") or "") and not request.headers.get("x-api-key"):
            return httpx.Response(401, json={"message": "unauthorized"})
        if self.expire_next:
            self.expire_next = False
            return httpx.Response(401, json={"message": "expired"})
        handler = self.routes.get((request.method, path))
        if handler is None:
            return httpx.Response(404, json={"message": "nope"})
        if callable(handler):
            return handler(request)
        return httpx.Response(
            200, json=handler, headers={"x-updated-csrf-token": "csrf-2"} if request.method == "POST" else {}
        )


@pytest.fixture
def console() -> FakeConsole:
    return FakeConsole()


@pytest.fixture(autouse=True)
def request_bodies_match_spec(monkeypatch):
    """Every fake console reaches the client through httpx.MockTransport: check each body it is sent against the spec."""
    checker = SpecBodies.get()
    problems: list[str] = []
    original = httpx.MockTransport.__init__

    def init(self, handler):
        def checked(request: httpx.Request):
            problems.extend(checker.errors(request))
            return handler(request)

        original(self, checked)

    monkeypatch.setattr(httpx.MockTransport, "__init__", init)
    yield
    assert not problems, "Request bodies that do not match openapi.yaml:\n" + "\n".join(dict.fromkeys(problems))


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        host="console.test",
        username="mcp",
        password="pw",
        api_key="key123",
        download_dir=tmp_path / "dl",
        enable_writes=False,
    )


@pytest.fixture(autouse=True)
def no_machine_environment(monkeypatch):
    """Tests must not see the developer's own persistent Windows variables (UNIFI_LOCAL_HOST and friends)."""
    from unifi_console_mcp import config

    monkeypatch.setattr(config, "_registry_lookup", lambda name: None)
    # Persistent user variables are also inherited by the process that runs pytest, so clear them here too
    for name in [n for n in os.environ if n.upper().startswith("UNIFI_")]:
        monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def _no_readback_delay(monkeypatch):
    """Re-reads after a write are not slowed down in tests."""
    from unifi_console_mcp import writes

    monkeypatch.setattr(writes, "READBACK_DELAY", 0.0)


@pytest.fixture(autouse=True)
def _no_credential_cache(monkeypatch):
    """Never read the developer's real credential cache during tests.

    The function is replaced rather than switched off through an environment variable, because some tests rebuild
    the whole process environment and would otherwise reach the real credential store.
    """
    from unifi_console_mcp import config

    monkeypatch.setattr(config, "_credential_cached", lambda field: "")
