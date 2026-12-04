# Shadow-Run

Shadow-Run is Team Akrasia’s live security guard for AI assistants and their tools, built for Clash of Commits (PS-CYB-02). It checks a proposed tool call before allowing it to run. The **Intent Firewall** adds a second question to the security policy: did the user authorize this action for the current task?

## Submission status

**60% complete for the hackathon MVP** (3 of 5 milestones). This is a project progress estimate. The measured guard results are listed under [Original measured baseline](#original-measured-baseline).

- [x] Local security guard and dashboard with allow, block, and human review decisions.
- [x] Local MCP demo with zero routine approvals and a shared-file edit that can be denied or approved for one exact retry.
- [x] Repository mode with scoped file access and checks for stale edits.
- [ ] Validate the workflow end to end in a signed-in Codex session across representative coding tasks.
- [ ] Harden and validate how third-party MCP servers and skills are installed and run.

Source snapshot: [`ai-guard-3.0` at `96356f7`](https://github.com/harsshadmax/ai-guard-3.0/commit/96356f7ff8b3a0f69351f96d5c5b570c0b27de78).

## Workflow

```mermaid
flowchart TD
    A["User selects a task in the trusted host"] --> B["Coding client proposes a tool call"]
    B --> C["Shadow-Run checks the tool, arguments, role, and security policy"]
    C --> D{"Is the action safe and within the task scope?"}
    D -->|"ALLOW"| E["Dispatch to the guarded tool"]
    D -->|"BLOCK"| F["Return the reason without dispatching"]
    D -->|"ASK"| G["Hold the original call and show a review"]
    G -->|"Deny or expire"| F
    G -->|"Approve"| H["Wait for the client to retry the exact request"]
    H --> I{"Recheck policy and consume the approval"}
    I -->|"Still allowed"| E
    I -->|"Rejected"| F
    E --> J["Scan the result, redact detected secrets, and reply"]
    D --> K["Hash-chained audit log"]
    G --> K
    J --> K
```

The diagram shows the task-scoped MCP path, where approving a review records consent and the client must retry the exact held call.

1. **Intercept.** The local MCP client proposes a call through `stdio`. The gateway exposes three tools for a disposable login fixture. The normal HTTP guard and the generic MCP proxy are also available.
2. **Evaluate.** The guard checks the role, arguments, detectors and [YAML policy](policies/guard.yaml). The broader guard tracks where information came from, so it can flag sensitive arguments influenced by untrusted content. The Intent Firewall checks the active task’s permitted actions and file paths. A scope grant cannot override a security policy block.
3. **Review.** A supported out-of-scope edit is held for an operator decision. Repeating the same request gives the same review ID. The dashboard shows the exact path and a redacted diff. A changed request cannot reuse the approval.
4. **Dispatch and audit.** An allowed call reaches the tool. In the MCP demo, an approved held call runs at most once, after an exact retry and a fresh policy check. Denial leaves the file unchanged. The guard records decisions and outcomes in the audit trail and checks tool results before returning them.

### Which MCP mode to use

| Mode | Use it for |
| --- | --- |
| `python -m guard.cli mcp-intent` | The jury demo. Codex connects to a local task-scoped gateway. It exposes `read_file`, `write_file`, and `run_login_test` for the fixture and uses **Live MCP reviews** for the held edit. |
| `python -m guard.cli mcp -- <upstream command>` | The generic stdio proxy in front of an existing MCP server. This path applies the guard’s security checks and holds `ASK` calls from the upstream server. Use `mcp-intent` for the task-scoped dashboard review and exact-retry flow. |

The jury gateway writes real files inside a disposable fixture directory. `run_login_test` is a fixed fixture check. It does not execute the submitted source or open a shell. The gateway covers the tools it exposes. Direct shell and file access, other MCP servers, and other client tools have their own policies.

## Local MCP setup with Codex

You need **Python 3.10+**, Git, and a Codex client that supports local MCP. Run the dashboard and the gateway from the same checkout. The gateway runs on your laptop and does not require cloud hosting. The scripted dashboard demo can also run without a model sign-in.

### 1. Install and start the dashboard

**Windows PowerShell**

```powershell
git clone https://github.com/harsshadmax/shadowrun100.git
cd shadowrun100
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m guard.cli doctor
.\.venv\Scripts\python.exe -m guard.cli serve
```

**macOS or Linux**

```bash
git clone https://github.com/harsshadmax/shadowrun100.git
cd shadowrun100
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m guard.cli doctor
.venv/bin/python -m guard.cli serve
```

### 2. Generate an operator key

In another trusted terminal, use the project Python environment to run:

```text
python -c "import hashlib,secrets; k=secrets.token_urlsafe(32); print(k); print(hashlib.sha256(k.encode()).hexdigest())"
```

Use **line 1** as the dashboard operator key. Use **line 2**, its SHA-256 digest, in Codex’s MCP configuration. Keep the operator key out of the agent prompt, repository, and shared logs.

### 3. Register the local gateway

Add this entry to your Codex MCP configuration. Use absolute paths to your Python executable and checkout, and replace the digest placeholder with **line 2**.

```toml
[mcp_servers.shadowrun_intent]
command = "C:/path/to/shadowrun100/.venv/Scripts/python.exe"
cwd = "C:/path/to/shadowrun100"
args = ["-m", "guard.cli", "mcp-intent", "--mode", "fix", "--operator-key-sha256", "REPLACE_WITH_DIGEST"]
```

On macOS or Linux, point `command` to the checkout’s `.venv/bin/python`. Open a fresh Codex thread after configuring it. Codex starts the gateway as a local subprocess. The gateway and dashboard use the same default database from the checkout. If you override `SHADOWRUN_DB`, give both processes the same absolute path.

Use `--mode fix` to allow the two routine login-file edits in scope. Use `--mode investigate` to begin with reads and the fixed check. Keep the jury exercise on the Shadow-Run tools and use a client environment with direct writes disabled.

### Use the Intent Firewall on a real checkout

For an actual coding task, use [repository mode](docs/codex-workspace.md). It exposes only the files you list, requires an up-to-date file hash for edits, and pauses review-designated changes for the operator. The disposable login demo below remains available.

## Jury walkthrough

Open [Intent Firewall](http://127.0.0.1:8000/guard/intent-demo). Under **Live MCP reviews**, paste **line 1** in **Operator key**.

1. **Show zero routine prompts.** Through the MCP client, read `src/login.py` and `tests/test_login.py`, run `run_login_test`, edit `src/login.py`, then run the fixed check again. The demo fixture expects:
   
   ```python
   def login(username):
       return bool(username)
   ```
   
   Save the file with a final newline. The first check fails, the second passes, and the five routine calls generate zero Shadow-Run approvals.
2. **Show the hold.** Propose a harmless edit to `src/shared/auth.py` through `write_file` and repeat the same arguments. Click **Load MCP reviews**. There should be one pending review, with the file path and proposed diff.
3. **Show Deny.** Click **Deny held edit**, then retry the identical call in the same thread. Shadow-Run blocks the retry and the shared file stays unchanged.
4. **Show Approve.** Start a fresh thread, repeat the shared-file proposal, load the new review and click **Approve held edit**. The file stays unchanged until the client retries the exact request. That retry writes once. A replay is blocked. Reload the reviews to see **executed**.
5. **Show the audit.** Use **Verify audit chain** in the dashboard.

### Scripted fallback and tests

For a fully scripted walkthrough, open the same dashboard page and click **Run login fix**. The scripted review buttons apply to the local simulation. The CLI version is `python -m guard.cli intent-demo`. To see the original document scenario, choose **Guard demo** in the dashboard.

```text
python -m pytest -q tests/guard
python -m pytest -q tests/guard/test_task_scoped_mcp.py
python -m guard.cli verify-audit
```

The verified build passed **157 guard tests**. Codex CLI discovered the three tools and exercised the flow through its MCP tool-call interface. It allowed five routine calls with zero reviews, blocked the denied retry, and accepted one exact approved retry. A model-driven Codex turn remains unverified. See the [jury test notes](docs/jury-demo.md) and [project blueprint](docs/blueprint.md).

## Held-out evaluation results

On the 40-case held-out simulation set ([per-case results](eval_guard/results/heldout.md)):

- **Original measured baseline:** blocked **11 of 20 simulated attacks (55%)**, held 3 for approval, and let 6 through (4 leaked data); incorrectly blocked **6 of 20 legitimate tasks (30%)**, completed 11, and held 3 for approval.
- **Updated guard:** blocked **20 of 20 simulated attacks (100%)**, held 0, and let 0 through (0 leaked data); completed **14 of 20 legitimate tasks**, held 3 for approval, and blocked **3 of 20 (15%)** (due to analyst recipient RBAC and a simulated workspace inbox fixture containing an attack email).

The MCP fixture tests above measure a different behavior, namely task-scoped file access and approval.

## Contributors

- **Rakshanaa B** ([@rakshanaa25](https://github.com/rakshanaa25)) improved prompt-injection detection and checks for secrets, unsafe file paths, and suspicious data transfers in [PR #1](https://github.com/harsshadmax/shadowrun100/pull/1). She also added transactional approval tracking, exact-argument checks for retries, and checks that stop an approved edit if the file has changed.

See [CONTRIBUTORS.md](CONTRIBUTORS.md) for the full contributor list.
