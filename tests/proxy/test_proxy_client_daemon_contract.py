"""Contract tests: ProxyClient must return domain objects over daemon IPC.

The daemon serializes InterceptedRequest / MatchReplaceRule to dicts on the
wire; the client facade must deserialize them back so ProxyAPI (project export
/ import) keeps working under the daemon engine (FX-CORE-1 / FX-CORE-2).
"""

from __future__ import annotations

from unittest.mock import MagicMock

from pentool.api.proxy_api import ProxyAPI
from pentool.modules.match_replace import MatchReplaceRule
from pentool.proxy.client import ProxyClient
from pentool.utils.intercepted_request import InterceptedRequest


def _req_dict(**overrides):
    data = {
        "id": "req-1",
        "method": "POST",
        "url": "http://t.test/login",
        "headers": {"Host": "t.test"},
        "body": "a=1",
        "timestamp": "2026-01-02T00:00:00+00:00",
        "state": "forwarded",
        "was_modified": False,
        "is_https": False,
        "is_websocket": False,
        "response": None,
    }
    data.update(overrides)
    return data


def _rule_dict(**overrides):
    data = {
        "id": "r1",
        "match": "foo",
        "replace": "bar",
        "target": "request",
        "scope": "body",
        "is_regex": False,
        "enabled": True,
    }
    data.update(overrides)
    return data


def _client_with_daemon_replies(replies, commands=None):
    """ProxyClient wired to a fake daemon replying with wire-format dicts."""
    client = ProxyClient(host="127.0.0.1", port=1234)
    client._cmd_sock = MagicMock()
    recorded = commands if commands is not None else []

    def _fake_command(cmd):
        recorded.append(cmd)
        name = cmd.get("cmd")
        reply = replies.get(name, {"ok": True})
        return reply(cmd) if callable(reply) else reply

    client._command = _fake_command
    return client, recorded


class TestGetRequestsDeserializes:
    def test_returns_intercepted_request_objects(self):
        client, _ = _client_with_daemon_replies(
            {"get_requests": {"ok": True, "requests": [_req_dict()]}}
        )
        reqs = client.get_requests(limit=5)
        assert len(reqs) == 1
        req = reqs[0]
        assert isinstance(req, InterceptedRequest)
        assert req.id == "req-1"
        assert req.method == "POST"
        assert req.to_dict()["url"] == "http://t.test/login"


class TestMatchReplaceRulesDeserializes:
    def test_returns_rule_objects(self):
        client, _ = _client_with_daemon_replies(
            {"get_rules": {"ok": True, "rules": [_rule_dict()]}}
        )
        rules = client.match_replace_rules
        assert len(rules) == 1
        rule = rules[0]
        assert isinstance(rule, MatchReplaceRule)
        assert rule.enabled is True
        assert rule.target == "request"
        assert rule.to_dict()["match"] == "foo"


class TestReplaceRequestsCommand:
    def test_sends_replace_requests_with_serialized_requests(self):
        client, commands = _client_with_daemon_replies({})
        client.replace_requests([InterceptedRequest.from_dict(_req_dict())])
        assert commands == [{"cmd": "replace_requests", "requests": [_req_dict()]}]


class TestProxyApiOverDaemonClient:
    def test_export_project_data_does_not_crash(self):
        client, _ = _client_with_daemon_replies(
            {
                "get_requests": {"ok": True, "requests": [_req_dict()]},
                "get_rules": {"ok": True, "rules": [_rule_dict()]},
            }
        )
        client._scope = ["a.com"]
        api = ProxyAPI()
        api.set_proxy(client)

        data = api.export_project_data()

        assert data["proxy"]["scope"] == ["a.com"]
        assert data["proxy"]["match_replace"] == [_rule_dict()]
        assert data["http_history"] == [_req_dict()]

    def test_import_project_data_does_not_crash_and_replaces_requests(self):
        client, commands = _client_with_daemon_replies({})
        api = ProxyAPI()
        api.set_proxy(client)
        payload = {
            "proxy": {"scope": ["a.com"], "match_replace": [_rule_dict()]},
            "http_history": [_req_dict()],
        }

        loaded, msg = api.import_project_data(payload)

        assert loaded == 1
        assert msg == ""
        assert {"cmd": "set_scope", "hosts": ["a.com"]} in commands
        assert client.scope == ["a.com"]
        assert {"cmd": "set_rules", "rules": [_rule_dict()]} in commands
        replace_cmds = [c for c in commands if c.get("cmd") == "replace_requests"]
        assert len(replace_cmds) == 1
        assert replace_cmds[0]["requests"] == [_req_dict()]
