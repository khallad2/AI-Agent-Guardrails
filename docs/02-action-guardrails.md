# Layer 2: Action Guardrails & Scoped Tools (The Security Guard at the Vault)

> **Files:** `src/domain/action_guardrails.py`, `src/tools/scoped_tools.py`, `src/application/guardrail_middleware.py`  
> **Demo Commands:** `python3 -m src.main --demo action` and `python3 -m src.main --demo hitl`

---

## 1. Content Filters vs. Action Guardrails
A **Content Moderation Filter** checks whether text is *polite* (no slurs, no violence).  
An autonomous Coding Agent doesn't need a politeness filter—`DROP TABLE users;` and `rm -rf /workspace` are 100% polite! It needs **Action Guardrails** that inspect **every tool call** before execution.

---

## 2. The 5 Controls Implemented in Layer 2

### Control A: Scoped Tools (Principle of Least Privilege)
Instead of giving the LLM a single unrestricted `bash(command)` tool, we expose narrow, purpose-built tools in `src/tools/scoped_tools.py`:
* `read_file(path)` — read inside workspace only
* `write_file(path, content)` — write inside workspace only
* `run_tests()` — runs the project's test suite with fixed arguments
* `run_command(command)` — strictly allowlisted executable, executed with `shell=False`

### Control B: Path Containment (`os.path.realpath` + `os.path.commonpath`)
Naive string checks like `if "../" in path` are easily bypassed with symlinks or URL encoding. Instead, we resolve the canonical filesystem path:
```python
workspace_real = os.path.realpath(policy.workspace_root)
target_real = os.path.realpath(os.path.join(workspace_real, rel_path))
if os.path.commonpath([workspace_real, target_real]) != workspace_real:
    return BLOCK("Path traversal outside workspace")
```
This deterministically blocks both `../../etc/passwd` **and** malicious symlinks inside the repo pointing outside `/workspace`.

### Control C: Secret File Protection
Even *inside* the workspace, the agent is forbidden from touching sensitive files:
* Exact names & prefixes: `.env`, `.env.local`, `.env.production`, `id_rsa`, `id_ed25519`, `credentials.json`
* Directories: `.git/`, `.ssh/`, `.aws/`
* Extensions: `.pem`, `.key`, `.p12`

### Control D: Command Allowlist + Operator Blocking
We enforce an **Allowlist** of safe executables (`pytest`, `python3`, `ls`, `git`) **and** reject shell chaining operators (`&&`, `;`, `|`, `$(`, backticks) plus dangerous binaries (`rm -rf`, `curl`, `wget`, `sudo`, `chmod`, `drop table`). Furthermore, `subprocess.run(..., shell=False)` guarantees no subshell expansion occurs.

### Control E: Human-in-the-Loop (HITL) Gate
High-impact, irreversible actions (like `deploy_service`, database migrations, or deleting cloud resources) return `REQUIRE_HUMAN_APPROVAL`. The middleware pauses execution and invokes `human_approver(call, decision)`—if no human approves, it defaults to **fail-closed (`BLOCK`)**.
