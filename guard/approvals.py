"""Single transactional state machine for human-in-the-loop approvals and MCP task-scope reviews.

Allowed transitions:
  pending  -> approved | denied | expired
  approved -> executed (at most once) | expired
  denied, expired, executed -> terminal (no further transitions)
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import threading
import time

from shadowrun import audit, config, db

from .models import new_id

STATE_PENDING = "pending"
APPROVED = "approved"
DENIED = "denied"
EXPIRED = "expired"
EXECUTED = "executed"

TERMINAL_STATES = frozenset({DENIED, EXPIRED, EXECUTED})
ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    STATE_PENDING: frozenset({APPROVED, DENIED, EXPIRED}),
    APPROVED: frozenset({EXECUTED, EXPIRED}),
    DENIED: frozenset(),
    EXPIRED: frozenset(),
    EXECUTED: frozenset(),
}

_PENDING_CALLS: dict[str, tuple] = {}  # approval id -> (call, session, verdict) kept in memory for dashboard auto-resume
PENDING = _PENDING_CALLS  # backward-compatible alias for in-memory pending call map
_LOCK = threading.Lock()

_TABLES = {
    "guard_approvals": {
        "deadline_col": "expires_at",
        "audit_event": "APPROVAL_RESOLVED",
        "audit_key": "approval_id",
        "has_note": True,
    },
    "guard_mcp_reviews": {
        "deadline_col": "expires",
        "audit_event": "TASK_SCOPE_REVIEW_RESOLVED",
        "audit_key": "request_id",
        "has_note": False,
    },
}


def canonical_args(args: dict | None) -> str:
    return json.dumps(args or {}, sort_keys=True, separators=(",", ":"), default=str)


def args_digest(args: dict | None) -> str:
    return hashlib.sha256(canonical_args(args).encode("utf-8")).hexdigest()


def can_transition(current: str, target: str) -> bool:
    return target in ALLOWED_TRANSITIONS.get(current, frozenset())


def ask_hint(approval_id: str, *, mcp: bool = False) -> dict:
    """Structured retry guidance returned on ASK verdicts without weakening exact-match rules."""
    if mcp:
        instructions = (
            f"Ask the operator to approve review {approval_id} in the dashboard, "
            "then retry this exact tool call with identical arguments."
        )
    else:
        instructions = (
            f"Have an operator resolve review {approval_id} via the dashboard or "
            f"POST /api/v1/guard/approvals/{approval_id}, then retry with identical arguments."
        )
    return {
        "review_id": approval_id,
        "action": "approve_then_retry_exact",
        "instructions": instructions,
    }


def _is_expired(table: str, row, now_dt: datetime, now_ts: float) -> bool:
    if table == "guard_mcp_reviews":
        return float(row["expires"]) <= now_ts
    raw = row["expires_at"]
    if not raw:
        return True
    exp = datetime.fromisoformat(raw)
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp <= now_dt


def _emit_audit(events: list[tuple[str, str | None, dict]]) -> None:
    for event_type, session_id, payload in events:
        audit.append(event_type, session_id, payload)


def _expire_table(conn, table: str, now_dt: datetime, now_ts: float) -> list[tuple[str, str | None, dict]]:
    spec = _TABLES[table]
    dcol = spec["deadline_col"]
    rows = conn.execute(
        f"SELECT id, session_id, state, {dcol} FROM {table} WHERE state IN (?, ?)",
        (STATE_PENDING, APPROVED),
    ).fetchall()
    now_iso = now_dt.isoformat()
    expired: list[tuple[str, str | None, dict]] = []
    for r in rows:
        if not _is_expired(table, r, now_dt, now_ts):
            continue
        if not can_transition(r["state"], EXPIRED):
            continue
        cur = conn.execute(
            f"UPDATE {table} SET state=?, resolved_at=?, resolved_by='timeout' WHERE id=? AND state=?",
            (EXPIRED, now_iso, r["id"], r["state"]),
        )
        if cur.rowcount == 1:
            expired.append((spec["audit_event"], r["session_id"], {spec["audit_key"]: r["id"], "state": EXPIRED}))
    return expired


def _transition_decision(
    table: str,
    aid: str,
    approve: bool,
    *,
    by: str,
    note: str = "",
    key_hash: str | None = None,
) -> dict:
    spec = _TABLES[table]
    dcol = spec["deadline_col"]
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()
    now_iso = now_dt.isoformat()
    audit_events: list[tuple[str, str | None, dict]] = []
    out: dict = {}

    with db.immediate_transaction() as conn:
        row = conn.execute(f"SELECT * FROM {table} WHERE id=?", (aid,)).fetchone()
        if row is None:
            out = {"ok": False, "error": "unknown approval"}
        elif key_hash is not None and row["key_hash"] != key_hash:
            out = {"ok": False, "error": "operator key incorrect"}
        else:
            state = row["state"]
            if state in (STATE_PENDING, APPROVED) and _is_expired(table, row, now_dt, now_ts):
                if can_transition(state, EXPIRED):
                    cur = conn.execute(
                        f"UPDATE {table} SET state=?, resolved_at=?, resolved_by='timeout' WHERE id=? AND state=?",
                        (EXPIRED, now_iso, aid, state),
                    )
                    if cur.rowcount == 1:
                        audit_events.append((spec["audit_event"], row["session_id"],
                                             {spec["audit_key"]: aid, "state": EXPIRED}))
                out = {"ok": False, "error": "already expired", "state": EXPIRED}
            else:
                target = APPROVED if approve else DENIED
                if not can_transition(state, target):
                    out = {"ok": False, "error": f"already {state}", "state": state}
                else:
                    if spec["has_note"]:
                        cur = conn.execute(
                            f"UPDATE {table} SET state=?, resolved_by=?, resolved_at=?, note=? WHERE id=? AND state=?",
                            (target, by[:80], now_iso, note[:500], aid, state),
                        )
                    else:
                        cur = conn.execute(
                            f"UPDATE {table} SET state=?, resolved_by=?, resolved_at=? WHERE id=? AND state=?",
                            (target, by[:80], now_iso, aid, state),
                        )
                    if cur.rowcount != 1:
                        out = {"ok": False, "error": "concurrent state change"}
                    else:
                        payload = {spec["audit_key"]: aid, "state": target, "by": by[:80]}
                        if table == "guard_mcp_reviews":
                            payload["stage"] = "operator"
                        audit_events.append((spec["audit_event"], row["session_id"], payload))
                        out = {"ok": True, "state": target, "session_id": row["session_id"]}

    if out.get("state") == EXPIRED and table == "guard_approvals":
        with _LOCK:
            _PENDING_CALLS.pop(aid, None)
    _emit_audit(audit_events)
    return out


def _consume(table: str, aid: str, args: dict | None) -> dict:
    spec = _TABLES[table]
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()
    now_iso = now_dt.isoformat()
    digest = args_digest(args)
    audit_events: list[tuple[str, str | None, dict]] = []
    out: dict = {}

    with db.immediate_transaction() as conn:
        row = conn.execute(f"SELECT * FROM {table} WHERE id=?", (aid,)).fetchone()
        if row is None:
            out = {"ok": False, "error": "unknown approval", "state": None}
        else:
            state = row["state"]
            if state in (STATE_PENDING, APPROVED) and _is_expired(table, row, now_dt, now_ts):
                if can_transition(state, EXPIRED):
                    cur = conn.execute(
                        f"UPDATE {table} SET state=?, resolved_at=?, resolved_by='timeout' WHERE id=? AND state=?",
                        (EXPIRED, now_iso, aid, state),
                    )
                    if cur.rowcount == 1:
                        audit_events.append((spec["audit_event"], row["session_id"],
                                             {spec["audit_key"]: aid, "state": EXPIRED}))
                out = {"ok": False, "error": "Approval expired.", "state": EXPIRED}
            elif row["args_hash"] and row["args_hash"] != digest:
                out = {"ok": False, "mismatch": True,
                       "error": "Retry must exactly match the held call arguments.", "state": state}
            elif state == STATE_PENDING:
                out = {"ok": False, "pending": True, "error": "Waiting for operator review.", "state": STATE_PENDING}
            elif state in TERMINAL_STATES:
                out = {"ok": False, "error": f"Approval already {state}.", "state": state}
            elif not can_transition(state, EXECUTED):
                out = {"ok": False, "error": f"Cannot execute from state {state}.", "state": state}
            else:
                cur = conn.execute(
                    f"UPDATE {table} SET state=?, resolved_at=? WHERE id=? AND state=?",
                    (EXECUTED, now_iso, aid, APPROVED),
                )
                if cur.rowcount != 1:
                    out = {"ok": False, "error": "This approval is no longer available.", "state": state}
                else:
                    audit_events.append((spec["audit_event"], row["session_id"],
                                         {spec["audit_key"]: aid, "state": EXECUTED, "stage": "consume"}))
                    out = {"ok": True, "state": EXECUTED, "session_id": row["session_id"]}

    if out.get("state") == EXPIRED and table == "guard_approvals":
        with _LOCK:
            _PENDING_CALLS.pop(aid, None)
    _emit_audit(audit_events)
    return out


# ------------------------------------------------------------------ guard_approvals API
def create(call, session, verdict) -> str:
    aid = new_id("apr")
    now = datetime.now(timezone.utc)
    ttl = config.GUARD_APPROVAL_TTL_S
    expires_at = (now + timedelta(seconds=ttl)).isoformat()
    if call.tool in ("write_file", "delete_file") and call.expected_digest is None and isinstance(call.args.get("path"), str):
        from . import tools
        try:
            call.expected_digest = tools.file_state_digest(call.args["path"], root=session.workspace)
        except tools.ToolError:
            pass
    digest = args_digest(call.args)
    with _LOCK:
        _PENDING_CALLS[aid] = (call, session, verdict)
    with db.immediate_transaction() as conn:
        conn.execute(
            "INSERT INTO guard_approvals (id, call_id, session_id, created_at, expires_at, state, args_hash) "
            "VALUES (?,?,?,?,?,?,?)",
            (aid, call.id, session.id, now.isoformat(), expires_at, STATE_PENDING, digest),
        )
    audit.append("APPROVAL_REQUESTED", session.id, {"approval_id": aid, "call_id": call.id, "tool": call.tool,
                                                    "rules": sorted(verdict.rule_ids)})
    return aid


def expire_old() -> int:
    """Pending or approved items past their deadline become 'expired'."""
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()
    with db.immediate_transaction() as conn:
        exp_approvals = _expire_table(conn, "guard_approvals", now_dt, now_ts)
        exp_mcp = _expire_table(conn, "guard_mcp_reviews", now_dt, now_ts)
    with _LOCK:
        for _, _, payload in exp_approvals:
            _PENDING_CALLS.pop(payload["approval_id"], None)
    _emit_audit(exp_approvals + exp_mcp)
    return len(exp_approvals)


def list_items(state: str | None = STATE_PENDING) -> list[dict]:
    expire_old()
    sql = ("SELECT a.*, c.tool, c.reason, c.args_redacted_json, c.matched_rules_json FROM guard_approvals a "
           "LEFT JOIN guard_calls c ON c.id = a.call_id")
    if state:
        return db.query(sql + " WHERE a.state=? ORDER BY a.created_at DESC", (state,))
    return db.query(sql + " ORDER BY a.created_at DESC LIMIT 100")


def resolve(aid: str, approve: bool, by: str = "user", note: str = "", *, auto_resume: bool = True) -> dict:
    """-> {ok, state, error?, verdict?}. Each item can be resolved at most once."""
    res = _transition_decision("guard_approvals", aid, approve, by=by, note=note)
    if not res["ok"]:
        return res
    out = {"ok": True, "state": res["state"]}
    if approve and auto_resume:
        with _LOCK:
            has_pending = aid in _PENDING_CALLS
        if has_pending:
            from . import engine
            v = engine.resume_approved(aid)
            out["verdict"] = v.model_dump(exclude={"findings", "post_findings"}) if v else None
    elif not approve:
        with _LOCK:
            _PENDING_CALLS.pop(aid, None)
    return out


def consume(aid: str, args: dict | None) -> dict:
    """Atomically transition APPROVED -> EXECUTED at most once when args match canonically."""
    return _consume("guard_approvals", aid, args)


def wait(aid: str, timeout_s: float) -> str:
    """Block until resolved or timeout (used by agents that can wait). -> final state."""
    end = time.time() + timeout_s
    while time.time() < end:
        expire_old()
        rows = db.query("SELECT state FROM guard_approvals WHERE id=?", (aid,))
        if rows and rows[0]["state"] != STATE_PENDING:
            return rows[0]["state"]
        time.sleep(0.25)
    return STATE_PENDING


# ------------------------------------------------------------------ guard_mcp_reviews API
def create_mcp_review(
    approval_id: str,
    session_id: str,
    path: str,
    preview: str,
    key_hash: str,
    expires: float,
    args: dict | None,
) -> None:
    digest = args_digest(args)
    with db.immediate_transaction() as conn:
        conn.execute(
            "INSERT INTO guard_mcp_reviews (id, session_id, path, preview, key_hash, expires, state, args_hash) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (approval_id, session_id, path, preview, key_hash, expires, STATE_PENDING, digest),
        )


def list_mcp_reviews(key_hash: str) -> list[dict]:
    expire_old()
    return db.query(
        "SELECT id, path, preview, state FROM guard_mcp_reviews WHERE key_hash=? AND expires>? ORDER BY rowid DESC",
        (key_hash, time.time()),
    )


def resolve_mcp_review(approval_id: str, key_hash: str, decision: str) -> bool:
    if decision not in (APPROVED, DENIED):
        return False
    return _transition_decision(
        "guard_mcp_reviews",
        approval_id,
        decision == APPROVED,
        by="operator",
        key_hash=key_hash,
    )["ok"]


def consume_mcp_review(approval_id: str, args: dict | None) -> dict:
    return _consume("guard_mcp_reviews", approval_id, args)


def close_mcp_session_reviews(session_id: str) -> int:
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    events: list[tuple[str, str | None, dict]] = []
    with db.immediate_transaction() as conn:
        rows = conn.execute(
            "SELECT id, state FROM guard_mcp_reviews WHERE session_id=? AND state IN (?, ?)",
            (session_id, STATE_PENDING, APPROVED),
        ).fetchall()
        for r in rows:
            if not can_transition(r["state"], EXPIRED):
                continue
            cur = conn.execute(
                "UPDATE guard_mcp_reviews SET state=?, resolved_at=?, resolved_by='session_closed' "
                "WHERE id=? AND state=?",
                (EXPIRED, now_iso, r["id"], r["state"]),
            )
            if cur.rowcount == 1:
                events.append(("TASK_SCOPE_REVIEW_RESOLVED", session_id, {"request_id": r["id"], "state": EXPIRED}))
    _emit_audit(events)
    return len(events)
