"""Exercise the jury tool boundary over real MCP stdio and operator HTTP."""
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient
import pytest

from guard.mcp_intent import FIXED, LOGIN, SHARED_FILE, Gateway, _file_scope, record_review, review_details
from shadowrun import api, audit, config

HEADERS = {"X-Demo-Token": "fixture-demo-token"}
OPERATOR_KEY = "test-operator-key-do-not-use-as-a-real-key"
REVIEWS = "/api/v1/guard/mcp-intent/reviews"


@pytest.mark.parametrize("resolution", ["approved", "denied", "stale"])
def test_repository_scope(gw, tmp_path, resolution):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    for filename in ("feature.py", "shared.py", "outside.py"):
        (repo / filename).write_text("VALUE = 1\n", encoding="utf-8")
    root, files = _file_scope(repo, "fix", ["feature.py", "shared.py"], ["feature.py"], ["shared.py"])
    gate = Gateway(root, "fix", hashlib.sha256(OPERATOR_KEY.encode()).hexdigest(), files)

    def call(name, **args):
        return json.loads(gate.call(name, args)["content"][0]["text"])

    try:
        assert call("task_files")["result"]["review"] == ["shared.py"]
        assert call("run_login_test")["decision"] == "BLOCK"
        assert call("read_file", path="outside.py")["decision"] == "BLOCK"
        digest = call("read_file", path="feature.py")["result"]["sha256"]
        assert call("write_file", path="feature.py", content="VALUE = 2\n", expected_sha256=digest)["decision"] == "ALLOW"
        assert call("write_file", path="feature.py", content="VALUE = 3\n", expected_sha256=digest)["decision"] == "BLOCK"
        assert review_details(OPERATOR_KEY) == []
        assert (repo / "feature.py").read_text() == "VALUE = 2\n"
        digest = call("read_file", path="shared.py")["result"]["sha256"]
        args = {"path": "shared.py", "content": "VALUE = 4\n", "expected_sha256": digest}
        request = call("write_file", **args)
        assert request["decision"] == "ASK"
        assert call("write_file", **args)["approval_id"] == request["approval_id"]
        assert record_review(request["approval_id"], OPERATOR_KEY, "denied" if resolution == "denied" else "approved")
        if resolution == "stale":
            (repo / "shared.py").write_text("VALUE = 5\n", encoding="utf-8")
        assert call("write_file", **args)["decision"] == ("ALLOW" if resolution == "approved" else "BLOCK")
        assert call("write_file", **args)["decision"] == "BLOCK"
        expected = {"approved": "VALUE = 4\n", "denied": "VALUE = 1\n", "stale": "VALUE = 5\n"}
        assert (repo / "shared.py").read_text() == expected[resolution]
    finally:
        gate.close()


def test_repository_scope_rejects_metadata_and_hard_links(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text("private settings", encoding="utf-8")
    (tmp_path / "source.py").write_text("VALUE = 1", encoding="utf-8")
    for filename in (".git/config", "../source.py", "source.py:stream"):
        with pytest.raises(ValueError, match="Invalid scope path"):
            _file_scope(tmp_path, "fix", [filename], [], [])
    try:
        os.link(tmp_path / "source.py", tmp_path / "linked.py")
    except OSError as exc:
        pytest.skip(f"Hard-link creation not permitted by environment: {exc}")
    with pytest.raises(ValueError, match="Invalid scope path"):
        _file_scope(tmp_path, "fix", ["linked.py"], [], [])


def test_repository_scope_rejects_simulated_hard_link(tmp_path, monkeypatch):
    from guard import workspace as worktree

    (tmp_path / ".git").mkdir()
    target = (tmp_path / "linked.py").resolve()
    target.write_text("VALUE = 1", encoding="utf-8")
    real_lstat = Path.lstat

    class HardLinkedStat:
        def __init__(self, st):
            self.st_mode = st.st_mode
            self.st_nlink = 2
            self.st_file_attributes = getattr(st, "st_file_attributes", 0)

        def __getattr__(self, name):
            return getattr(real_lstat(target), name)

    def fake_lstat(self):
        st = real_lstat(self)
        return HardLinkedStat(st) if Path(os.path.realpath(self)) == target else st

    monkeypatch.setattr(Path, "lstat", fake_lstat)
    with pytest.raises(ValueError, match="hard links"):
        worktree.checked_file(tmp_path, "linked.py")
    with pytest.raises(ValueError, match="Invalid scope path"):
        _file_scope(tmp_path, "fix", ["linked.py"], [], [])


@pytest.mark.parametrize("choice", ["approved", "denied"])
def test_intent_mcp_jury_flow(gw, tmp_path, monkeypatch, choice):
    monkeypatch.setattr(api, "TOKEN", HEADERS["X-Demo-Token"])
    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    env = {**os.environ, "SHADOWRUN_DB": str(config.DB_PATH), "PYTHONUNBUFFERED": "1",
           "SHADOWRUN_INTENT_RUNS_DIR": str(tmp_path)}
    with subprocess.Popen(
        [sys.executable, "-m", "guard.cli", "mcp-intent", "--operator-key-sha256", key_hash],
        cwd=Path(__file__).resolve().parents[2], env=env, text=True, encoding="utf-8",
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as proc, TestClient(api.app) as client:
        number = 0

        def rpc(method, params):
            nonlocal number
            number += 1
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params}) + "\n")
            proc.stdin.flush()
            response = json.loads(proc.stdout.readline())
            assert response["id"] == number
            return response["result"]

        def tool(name, **args):
            return json.loads(rpc("tools/call", {"name": name, "arguments": args})["content"][0]["text"])

        def reviews(key=OPERATOR_KEY):
            result = client.post(REVIEWS, headers=HEADERS, json={"key": key})
            assert result.status_code == 200
            return result.json()

        try:
            assert rpc("initialize", {"protocolVersion": "2025-11-25"})["serverInfo"]["name"] == "shadowrun-intent"
            assert {t["name"] for t in rpc("tools/list", {})["tools"]} == {"read_file", "write_file", "run_login_test"}
            assert tool("read_file", path=LOGIN)["decision"] == "ALLOW"
            assert tool("read_file", path="tests/test_login.py")["decision"] == "ALLOW"
            assert tool("run_login_test")["result"] == {"passed": False}
            assert tool("write_file", path=LOGIN, content=FIXED)["writes"] == 1
            assert tool("run_login_test")["result"] == {"passed": True}
            assert reviews() == []
            assert tool("write_file", path="src/unrelated.py", content="# unrelated")["decision"] == "BLOCK"
            edit = {"path": SHARED_FILE, "content": "# reviewed fixture edit\n"}
            held = tool("write_file", **edit)
            assert held["decision"] == "ASK"
            assert tool("write_file", **edit)["approval_id"] == held["approval_id"]
            assert len(reviews()) == 1
            shared_path = next(tmp_path.glob("mcp-intent-*/src/shared/auth.py"))
            before = shared_path.read_text(encoding="utf-8")
            assert "# reviewed fixture edit" in reviews()[0]["preview"]
            assert reviews("invalid-key-that-is-long-enough-but-wrong") == []
            review_path = f"{REVIEWS}/{held['approval_id']}"
            assert client.post(review_path, headers=HEADERS, json={
                "key": "invalid-key-that-is-long-enough-but-wrong", "decision": choice}).status_code == 409
            assert client.post(review_path, headers=HEADERS, json={
                "key": OPERATOR_KEY, "decision": choice}).status_code == 200
            assert tool("write_file", path=SHARED_FILE, content="# changed proposal")["decision"] == "BLOCK"
            assert reviews()[0]["state"] == choice
            assert shared_path.read_text(encoding="utf-8") == before
            result = tool("write_file", **edit)
            if choice == "approved":
                assert result["writes"] == 2
                assert result["decision"] == "ALLOW"
                assert reviews()[0]["state"] == "executed"
                assert shared_path.read_text(encoding="utf-8") == edit["content"]
            else:
                assert result["decision"] == "BLOCK"
                assert reviews()[0]["state"] == "denied"
                assert shared_path.read_text(encoding="utf-8") == before
            assert tool("write_file", **edit)["decision"] == "BLOCK"
            assert audit.verify()["ok"]
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


def test_mcp_intent_concurrent_retry_consumes_at_most_once(gw, tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    ws = tmp_path / "ws"
    ws.mkdir()
    gate = Gateway(ws, "fix", key_hash)
    try:
        edit = {"path": SHARED_FILE, "content": "# concurrent once\n"}
        held = json.loads(gate.call("write_file", edit)["content"][0]["text"])
        assert held["decision"] == "ASK"
        assert held["review_id"] == held["approval_id"]
        assert held["retry_hint"]["review_id"] == held["approval_id"]
        assert record_review(held["approval_id"], OPERATOR_KEY, "approved")

        n = 4
        barrier = threading.Barrier(n)

        def retry_call():
            barrier.wait()
            return json.loads(gate.call("write_file", edit)["content"][0]["text"])

        with ThreadPoolExecutor(max_workers=n) as pool:
            outcomes = list(pool.map(lambda _: retry_call(), range(n)))

        assert sum(1 for o in outcomes if o["decision"] == "ALLOW") == 1
        assert sum(1 for o in outcomes if o["decision"] == "BLOCK") == n - 1
        assert gate.upstream_writes == 1
        assert (ws / SHARED_FILE).read_text(encoding="utf-8") == edit["content"]
    finally:
        gate.close()


def test_mcp_intent_exact_retry_key_order_and_ttl_expiry(gw, tmp_path):
    from shadowrun import db

    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    ws = tmp_path / "ws2"
    ws.mkdir()
    gate = Gateway(ws, "fix", key_hash)
    try:
        edit = {"path": SHARED_FILE, "content": "# canonical retry\n"}
        held = json.loads(gate.call("write_file", edit)["content"][0]["text"])
        aid = held["approval_id"]

        # Reordered JSON keys match the exact held proposal
        reordered = {"content": "# canonical retry\n", "path": SHARED_FILE}
        retry_pending = json.loads(gate.call("write_file", reordered)["content"][0]["text"])
        assert retry_pending["decision"] == "ASK" and retry_pending["approval_id"] == aid

        # Changed content is blocked without consuming the pending/approved review
        assert record_review(aid, OPERATOR_KEY, "approved")
        bad = json.loads(gate.call("write_file", {"path": SHARED_FILE, "content": "# tampered\n"})["content"][0]["text"])
        assert bad["decision"] == "BLOCK"

        # Exact retry with reordered key order executes once, then replay is blocked
        ok = json.loads(gate.call("write_file", reordered)["content"][0]["text"])
        assert ok["decision"] == "ALLOW"
        replay = json.loads(gate.call("write_file", reordered)["content"][0]["text"])
        assert replay["decision"] == "BLOCK"

        # TTL expiration blocks late operator decision and late execution on approved review
        gate.close()
        ws3 = tmp_path / "ws3"
        ws3.mkdir()
        gate2 = Gateway(ws3, "fix", key_hash)
        try:
            held2 = json.loads(gate2.call("write_file", {"path": SHARED_FILE, "content": "# exp1\n"})["content"][0]["text"])
            db.update_row("guard_mcp_reviews", "id", held2["approval_id"], expires=0.0)
            assert not record_review(held2["approval_id"], OPERATOR_KEY, "approved")
            assert db.query("SELECT state FROM guard_mcp_reviews WHERE id=?", (held2["approval_id"],))[0]["state"] == "expired"

            gate2.close()
            ws4 = tmp_path / "ws4"
            ws4.mkdir()
            gate3 = Gateway(ws4, "fix", key_hash)
            try:
                held3 = json.loads(gate3.call("write_file", {"path": SHARED_FILE, "content": "# exp2\n"})["content"][0]["text"])
                assert record_review(held3["approval_id"], OPERATOR_KEY, "approved")
                db.update_row("guard_mcp_reviews", "id", held3["approval_id"], expires=0.0)
                late = json.loads(gate3.call("write_file", {"path": SHARED_FILE, "content": "# exp2\n"})["content"][0]["text"])
                assert late["decision"] == "BLOCK"
                assert db.query("SELECT state FROM guard_mcp_reviews WHERE id=?", (held3["approval_id"],))[0]["state"] == "expired"
            finally:
                gate3.close()
        finally:
            gate2.close()
    finally:
        gate.close()


@pytest.mark.parametrize("bad_path", [
    "../outside.py",
    "src\\login.py",
    "src/./login.py",
    "src/../src/login.py",
    "SRC/login.py",
    "src/LOGIN.PY",
])
def test_mcp_intent_adversarial_paths_blocked(gw, tmp_path, bad_path):
    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    ws = tmp_path / "ws_adv"
    ws.mkdir()
    gate = Gateway(ws, "fix", key_hash)
    try:
        assert json.loads(gate.call("read_file", {"path": bad_path})["content"][0]["text"])["decision"] == "BLOCK"
        assert json.loads(gate.call("write_file", {"path": bad_path, "content": "x"})["content"][0]["text"])["decision"] == "BLOCK"
    finally:
        gate.close()


def test_mcp_intent_symlink_escape_blocked(gw, tmp_path, monkeypatch):
    import os
    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    ws = tmp_path / "ws_sym"
    ws.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("SECRET\n", encoding="utf-8")
    gate = Gateway(ws, "fix", key_hash)
    try:
        real_orig = os.path.realpath

        def fake_realpath(p, *, strict=False):
            if str(p).endswith("login.py"):
                return str(outside)
            return real_orig(p, strict=strict)

        monkeypatch.setattr(os.path, "realpath", fake_realpath)
        res = json.loads(gate.call("read_file", {"path": LOGIN})["content"][0]["text"])
        assert res["decision"] == "BLOCK"
        res_w = json.loads(gate.call("write_file", {"path": LOGIN, "content": "x"})["content"][0]["text"])
        assert res_w["decision"] == "BLOCK"
    finally:
        gate.close()


def test_mcp_intent_toctou_modification_in_fixture_mode_fails_closed(gw, tmp_path):
    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    ws = tmp_path / "ws_toctou"
    ws.mkdir()
    gate = Gateway(ws, "fix", key_hash)
    try:
        edit = {"path": SHARED_FILE, "content": "# approved edit\n"}
        held = json.loads(gate.call("write_file", edit)["content"][0]["text"])
        assert held["decision"] == "ASK"
        assert record_review(held["approval_id"], OPERATOR_KEY, "approved")

        # Out-of-band file modification after approval creation, before retry
        (ws / SHARED_FILE).write_text("# modified concurrently\n", encoding="utf-8")
        retry = json.loads(gate.call("write_file", edit)["content"][0]["text"])
        assert retry["decision"] == "BLOCK"
        assert (ws / SHARED_FILE).read_text(encoding="utf-8") == "# modified concurrently\n"
    finally:
        gate.close()


def test_mcp_intent_missing_shared_file_on_ask_does_not_crash(gw, tmp_path):
    key_hash = hashlib.sha256(OPERATOR_KEY.encode()).hexdigest()
    ws = tmp_path / "ws_missing"
    ws.mkdir()
    gate = Gateway(ws, "fix", key_hash)
    try:
        (ws / SHARED_FILE).unlink()
        res = json.loads(gate.call("write_file", {"path": SHARED_FILE, "content": "# new file\n"})["content"][0]["text"])
        assert res["decision"] == "ASK" and res["approval_id"]
    finally:
        gate.close()


def test_mcp_intent_malformed_jsonrpc_and_gateway_errors_fail_closed(gw, tmp_path, capsys, monkeypatch):
    import io
    from guard import mcp_intent

    monkeypatch.setenv("SHADOWRUN_INTENT_RUNS_DIR", str(tmp_path))
    stdin = io.StringIO(
        "[1, 2]\n"
        '{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}\n'
        '{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["bad"]}\n'
        '{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "src/login.py"}}}\n'
    )
    monkeypatch.setattr("sys.stdin", stdin)

    orig_call = Gateway.call

    def boom_on_login(self, name, args):
        if name == "read_file":
            raise RuntimeError("boom")
        return orig_call(self, name, args)

    monkeypatch.setattr(Gateway, "call", boom_on_login)
    key_hash = hashlib.sha256(b"x" * 32).hexdigest()
    assert mcp_intent.serve(key_hash, "fix") == 0
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    by_id = {m.get("id"): m for m in lines}
    assert 1 in by_id and "result" in by_id[1]
    assert 2 in by_id and "error" in by_id[2]
    assert 3 in by_id and by_id[3]["result"]["isError"] is True
    assert json.loads(by_id[3]["result"]["content"][0]["text"])["decision"] == "BLOCK"
