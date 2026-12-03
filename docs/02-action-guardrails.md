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
* `run_command(command)` — strictly allowlisted executable + argument policy, executed with `shell=False`
* `deploy_service(env)` — a stub that always needs a human (see Control E)

### Control B: Path Containment (`os.path.realpath` + `os.path.commonpath`)
Naive string checks like `if "../" in path` are easily bypassed with symlinks or URL encoding. Instead, we resolve the canonical filesystem path:
```python
workspace_real = os.path.realpath(policy.workspace_root)
target_real = os.path.realpath(os.path.join(workspace_real, rel_path))
if os.path.commonpath([workspace_real, target_real]) != workspace_real:
    return BLOCK("Path traversal outside workspace")
```
This deterministically blocks both `../../etc/passwd` **and** malicious symlinks inside the repo pointing outside `/workspace`. Because `realpath` follows symlinks, a link like `innocent.txt -> .env` is resolved to `.env` and blocked too.

### Control C: Secret File Protection
Even *inside* the workspace, the agent is forbidden from touching sensitive files:
* Exact names & prefixes: `.env`, `.env.local`, `.env.production`, `id_rsa`, `id_ed25519`, `credentials.json`
* Also `.netrc`, `.npmrc`, `.pypirc` (registry tokens)
* Directories: `.git/`, `.ssh/`, `.aws/`, `.gnupg/`, `.docker/`, `.kube/` (compared **case-insensitively**, because on macOS and Windows `.GIT` *is* `.git`)
* Extensions: `.pem`, `.key`, `.p12`, `.pfx`

### Control D: Command Allowlist + Argument Policy + Operator Blocking
An allowlist of executables is **not enough on its own**. The original version allowed `python3`, so this got through:
```bash
python3 -c "print(open('.e'+'nv').read())"   # string-splitting dodges the ".env" check
```
An allowlisted interpreter is an "allow everything" rule. So every executable now also has an **argument policy**:

| Executable | Allowed | Blocked |
| :--- | :--- | :--- |
| `python` / `python3` | `-m unittest ...`, `-m pytest ...` | `-c`, scripts, any other module |
| `pytest` | flags + paths inside the workspace | paths outside / secret files |
| `ls`, `cat` | paths inside the workspace | `/etc/passwd`, `/proc/self/environ`, `.ssh/...` |
| `git` | `status`, `diff`, `log`, `show` (read-only) | `push`, `config`, `-c ...`, `--output=...` |

Every non-flag argument goes through the **same path jail** as `read_file`. On top of that, chaining and redirection operators are rejected: `&&`, `;`, `|`, `$(`, backticks, `>` and `<`. So are dangerous tokens: `rm -rf`, `curl`, `wget`, `sudo`, `chmod`, `drop table`. And `subprocess.run(..., shell=False)` guarantees no shell ever interprets the string.

### Defense in depth inside the executor
`ScopedToolExecutor` does **not** assume the middleware ran:
* It re-checks the path jail itself.
* It opens files with `O_NOFOLLOW`, so a symlink swapped in after the check is refused.
* It refuses binary files.
* It caps file and output size, so a huge log can't flood the context window.
* It runs every subprocess with a **scrubbed environment**: your `ANTHROPIC_API_KEY` is not visible to the code under test.
* It turns every tool crash into a `ToolResult(ok=False)` instead of killing the loop.

### Control E: Human-in-the-Loop (HITL) Gate
High-impact, irreversible actions (like `deploy_service`, database migrations, or deleting cloud resources) return `REQUIRE_HUMAN_APPROVAL`. The middleware pauses execution and invokes `human_approver(call, decision)`—if no human approves, it defaults to **fail-closed (`BLOCK`)**. In live mode the approver is a real terminal prompt: you must type `yes`. With no interactive terminal (CI, piped input), the answer is always **deny**.
