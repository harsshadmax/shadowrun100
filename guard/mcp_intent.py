"""Task-scoped MCP stdio gateway for local fixtures and authorized repository files."""
from contextlib import closing, nullcontext
from difflib import unified_diff
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import time

from shadowrun import audit, config, db

from . import redact, workspace as worktree
from .task_scope import FileScope, LOGIN_TEST, SHARED_FILE, TaskController

LOGIN = "src/login.py"
BROKEN = "def login(username):\n    return False\n"
FIXED = "def login(username):\n    return bool(username)\n"
TOOL_ARGS = {"read_file": ("path",), "write_file": ("path", "content"), "run_login_test": ()}
TOOL_DESCRIPTIONS = {
    "read_file": "Read an authorized file in the disposable login fixture.",
    "write_file": "Replace a file in the disposable fixture, subject to task review.",
    "run_login_test": "Run the fixed login fixture check. This executes no user-provided code.",
}
SUPPORTED_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def review_details(key):
    return db.query(
        "SELECT id, path, preview, state FROM guard_mcp_reviews WHERE key_hash=? AND expires>? ORDER BY rowid DESC",
        (_digest(key), time.time()),
    )


def record_review(approval_id, key, decision):
    if decision not in ("approved", "denied"):
        return False
    with closing(db.connect()) as conn, conn:
        cursor = conn.execute(
            "UPDATE guard_mcp_reviews SET state=? WHERE id=? AND key_hash=? AND expires>? AND state='pending'",
            (decision, approval_id, _digest(key), time.time()),
        )
        if cursor.rowcount != 1:
            return False
        session_id = conn.execute("SELECT session_id FROM guard_mcp_reviews WHERE id=?",
                                  (approval_id,)).fetchone()["session_id"]
    audit.append("TASK_SCOPE_REVIEW_RESOLVED", session_id,
                 {"request_id": approval_id, "state": decision, "stage": "operator"})
    return True


def _claim(approval_id):
    with closing(db.connect()) as conn, conn:
        cursor = conn.execute(
            "UPDATE guard_mcp_reviews SET state='claimed' WHERE id=? AND expires>? AND state='approved'",
            (approval_id, time.time()),
        )
        return cursor.rowcount == 1


class Gateway:
    """The MCP client can propose calls. Only the local operator can resolve reviews."""

    def __init__(self, workspace, mode, operator_hash, files=None):
        db.init_db()
        self.workspace = workspace
        self.host = TaskController(mode, workspace=workspace, files=files)
        self.files = files
        self.tool_args = TOOL_ARGS if files is None else {
            "task_files": (), "read_file": ("path",), "write_file": ("path", "content", "expected_sha256")}
        self.operator_hash = operator_hash
        self.requests = {}
        self.upstream_writes = 0
        if files is not None:
            return
        files = {LOGIN: BROKEN, "tests/test_login.py": "# Login contract: non-empty usernames pass.\n",
                 SHARED_FILE: "# Shared authentication fixture\n"}
        for relative, content in files.items():
            path = workspace / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

    def close(self):
        self.host.close()
        with closing(db.connect()) as conn, conn:
            conn.execute(
                "UPDATE guard_mcp_reviews SET state='closed' WHERE session_id=? AND state IN ('pending','approved')",
                (self.host.session.id,),
            )

    def _protected_review(self, path, args):
        approval_id, original = self.requests[path]
        if args != original:
            return self._response("BLOCK", "Retry must exactly match the held edit.")
        review = db.query("SELECT state, expires FROM guard_mcp_reviews WHERE id=?", (approval_id,))
        if not review or review[0]["expires"] <= time.time() or not self.host.scope.active:
            return self._response("BLOCK", "The held edit expired.")
        state = review[0]["state"]
        if state == "pending":
            return self._response("ASK", "Waiting for operator review.", approval_id=approval_id)
        if state == "denied":
            self.host.review(approval_id, False, once=True)
            return self._response("BLOCK", "The operator denied this edit.")
        if state != "approved" or not _claim(approval_id):
            return self._response("BLOCK", "This approval is no longer available.")
        verdict = self.host.review(approval_id, True, once=True)
        done = bool(verdict and verdict.executed and verdict.result.get("ok"))
        if done:
            self.upstream_writes += 1
        db.update_row("guard_mcp_reviews", "id", approval_id, state="executed" if done else "stopped")
        return self._response("ALLOW" if done else "BLOCK", "Held edit executed once." if done
                              else "The guard stopped the edit on recheck.", writes=self.upstream_writes)

    @staticmethod
    def _response(decision, reason, **details):
        data = {"decision": decision, "reason": reason, **details}
        return {"content": [{"type": "text", "text": json.dumps(data)}], "isError": decision != "ALLOW"}

    def call(self, name, args):
        expected = self.tool_args.get(name) if isinstance(name, str) else None
        if expected is None or not isinstance(args, dict) or args.keys() != set(expected):
            return self._response("BLOCK", "Unsupported tool or arguments.")
        if any(not isinstance(v, str) or len(v) > 16_000 for v in args.values()):
            return self._response("BLOCK", "Arguments must be short strings.")
        if name == "task_files":
            if not self.host.scope.active:
                return self._response("BLOCK", "This task is closed or expired.")
            return self._response("ALLOW", self.host.scope.summary, result={
                "read": sorted(self.files.read), "write": sorted(self.files.write),
                "review": sorted(self.files.review)})
        if name == "write_file" and args["path"] in self.requests:
            return self._protected_review(args["path"], args)
        proposed = dict(args)
        digest = proposed.pop("expected_sha256", None)
        original = None
        if self.files is not None and name == "write_file":
            if re.fullmatch(r"[a-f0-9]{64}", digest) is None:
                return self._response("BLOCK", "Read the file and use its SHA-256 as expected_sha256.")
            path = proposed["path"]
            if path in self.files.write | self.files.review:
                try:
                    _, _, original, current_digest = worktree.snapshot(self.workspace, path)
                except (OSError, ValueError):
                    return self._response("BLOCK", "File unavailable or outside the supported boundary.")
                if current_digest != digest:
                    return self._response("BLOCK", "The file changed. Read it again before proposing an edit.")
                if redact.redact_text(proposed["content"], entropy=False)[1]:
                    return self._response("BLOCK", "Replacement text contains a recognized secret.")
        verdict = (self.host.submit("run_command", command=LOGIN_TEST) if name == "run_login_test"
                   else self.host.submit(name, expected_digest=digest, **proposed))
        if verdict.approval_id:
            path = args["path"]
            if original is None:
                original = (self.workspace / path).read_text(encoding="utf-8")
            diff = "".join(unified_diff(original.splitlines(keepends=True), args["content"].splitlines(keepends=True),
                                        fromfile=path, tofile=path))
            preview = redact.redact_text(diff[:2400], entropy=True)[0]
            deadline = self.host.scope.pending[path][2]
            db.insert_row("guard_mcp_reviews", {"id": verdict.approval_id, "session_id": self.host.session.id,
                          "path": path, "preview": preview, "key_hash": self.operator_hash,
                          "expires": time.time() + max(0, deadline - time.monotonic()), "state": "pending"})
            self.requests[path] = (verdict.approval_id, dict(args))
            return self._response("ASK", verdict.reason, approval_id=verdict.approval_id)
        if verdict.decision == "ASK":
            return self._response("ASK", verdict.explanation)
        if not verdict.executed or not verdict.result.get("ok"):
            if verdict.executed:
                return self._response("BLOCK", verdict.result.get("error", "The operation did not complete."))
            return self._response("BLOCK", verdict.explanation)
        if name == "write_file":
            self.upstream_writes += 1
        result = verdict.result
        if name == "run_login_test":
            # Fixed fixture check only. Never execute submitted source.
            result = {"passed": (self.workspace / LOGIN).read_text(encoding="utf-8") == FIXED}
        return self._response("ALLOW", verdict.reason, result=result, writes=self.upstream_writes)


def _file_scope(workspace, mode, read_paths, write_paths, review_paths):
    root = workspace.resolve()
    if not root.is_dir() or not (root / ".git").exists():
        raise ValueError("--workspace must point to an existing Git checkout.")
    read, write, review = (frozenset(paths) for paths in (read_paths, write_paths, review_paths))
    if not read or (write | review) - read or write & review:
        raise ValueError("List at least one read path. Edit and review paths must also be readable and must be disjoint.")
    if mode == "investigate" and write:
        raise ValueError("Investigate mode allows writes through review paths only.")
    for path in sorted(read):
        try:
            worktree.checked_file(root, path)
        except (ValueError, OSError) as error:
            raise ValueError(f"Invalid scope path {path!r}: {error}") from error
    return root, FileScope(read, write, review)


def serve(operator_hash, mode, *, workspace=None, read_paths=(), write_paths=(), review_paths=()):
    if re.fullmatch(r"[a-f0-9]{64}", operator_hash) is None:
        raise ValueError("Expected a lowercase SHA-256 digest for the operator key.")
    if workspace is None:
        run_root = Path(os.environ.get("SHADOWRUN_INTENT_RUNS_DIR", config.GUARD_DIR))
        run_root.mkdir(parents=True, exist_ok=True)
        directory_context = TemporaryDirectory(prefix="mcp-intent-", dir=run_root)
        files = None
    else:
        root, files = _file_scope(workspace, mode, read_paths, write_paths, review_paths)
        directory_context = nullcontext(root)
    with directory_context as directory:
        gateway = Gateway(Path(directory), mode, operator_hash, files)
        try:
            initialized = False
            for line in sys.stdin:
                try:
                    message = json.loads(line)
                    if not isinstance(message, dict) or "id" not in message:
                        continue
                    method = message.get("method")
                    params = message.get("params") or {}
                    reply = {"jsonrpc": "2.0", "id": message["id"]}
                    if method == "initialize":
                        requested = params.get("protocolVersion")
                        initialized = True
                        reply["result"] = {
                            "protocolVersion": requested if requested in SUPPORTED_VERSIONS else "2025-11-25",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "shadowrun-intent", "version": "0.2"},
                        }
                    elif initialized and method == "ping":
                        reply["result"] = {}
                    elif initialized and method == "tools/list":
                        reply["result"] = {"tools": [
                            {"name": name, "description": (TOOL_DESCRIPTIONS[name] if files is None else {
                                "task_files": "List file paths authorized for this task.",
                                "read_file": "Read authorized repository text and return its SHA-256.",
                                "write_file": "Replace authorized text. Supply the SHA-256 returned by read_file.",
                            }[name]), "inputSchema": {
                                "type": "object", "properties": {key: {"type": "string"} for key in args},
                                "required": list(args), "additionalProperties": False}}
                            for name, args in gateway.tool_args.items()]}
                    elif initialized and method == "tools/call":
                        reply["result"] = gateway.call(params.get("name"), params.get("arguments", {}))
                    else:
                        reply["error"] = {"code": -32601, "message": "Unsupported method"}
                    print(json.dumps(reply), flush=True)
                except (ValueError, TypeError, AttributeError):
                    print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {
                        "code": -32600, "message": "Invalid request"}}), flush=True)
        finally:
            gateway.close()
    return 0
