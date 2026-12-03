# 🛡️ AI Agent Guardrails: a Guarded Coding Agent + Docker Sandbox

[![CI](https://github.com/khallad2/AI-Agent-Guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/khallad2/AI-Agent-Guardrails/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small, readable, **fully tested** framework for running an autonomous AI coding agent on *auto mode* without:
* handing over your `.env` secrets,
* wiping your database,
* or burning your API budget in a silent loop.

It is the companion code for the **AI Guardrails** episode on the `@Khallad-tech` YouTube channel.

> **Golden Rule:** *The LLM proposes. Deterministic code disposes.*
> A prompt is not a security control. Every guardrail here is plain, unit-tested code that runs **outside the model**. The whole thing then runs inside a locked-down Docker sandbox.

---

## What's inside: 4 layers of defense

| Layer | Stops | Code | Guide |
| :--- | :--- | :--- | :--- |
| **1. Input guardrails** | Indirect prompt injection (hidden HTML comments, invisible Unicode, ASCII smuggling), secrets leaking to the LLM API, on the task **and on every tool output** | `src/domain/input_guardrails.py` | [docs/01](docs/01-input-guardrails.md) |
| **2. Action guardrails** | Reading `.env` / SSH keys, `../../` and symlink escapes, dangerous commands, `python -c` tricks, unapproved deploys (human-in-the-loop) | `src/domain/action_guardrails.py`, `src/tools/scoped_tools.py` | [docs/02](docs/02-action-guardrails.md) |
| **3. Loop & budget guardrails** | Infinite "200 OK" loops, runaway token bills (step cap, USD cap, doom-loop detector) | `src/domain/loop_budget_guardrails.py` | [docs/03](docs/03-loop-and-budget-guardrails.md) |
| **4. Docker sandbox** | Everything the first three miss: no network, read-only filesystem, no Linux capabilities, non-root, resource limits | `Dockerfile`, `run-sandbox.sh` | [docs/04](docs/04-docker-sandboxing.md) |

```mermaid
flowchart LR
    Task["Your task"] --> LLM["LLM<br/>(proposes a tool call)"]
    LLM --> L3["Layer 3: Loop & Budget<br/>max steps · USD cap · doom-loop"]
    L3 --> L2["Layer 2: Action Guardrails<br/>tool allowlist · path jail · secret block<br/>command policy · human approval"]
    L2 -->|BLOCK| Feedback["GUARDRAIL_BLOCKED<br/>sent back to the LLM"]
    L2 -->|ALLOW| Tools["Scoped tools"]
    Tools --> L4["Layer 4: Docker sandbox<br/>--network none · --read-only · --cap-drop ALL"]
    L4 --> L1["Layer 1: Input Guardrails on the output<br/>injection withheld · secrets redacted"]
    L1 --> LLM
    Feedback --> LLM
```

---

## Prerequisites

| You need | For | Check |
| :--- | :--- | :--- |
| **Python 3.10+** | everything | `python3 --version` |
| **Docker** (Docker Desktop on macOS/Windows, Docker Engine on Linux) | Layer 4 sandbox | `docker info` |
| **An Anthropic API key** | live mode only (optional) | [console.anthropic.com](https://console.anthropic.com) |

The offline demos and the whole test suite use **only the Python standard library**: no `pip install`, no API key.
On Windows, use **WSL2** (Ubuntu) and run every command from the WSL terminal.

---

## Quickstart

### 1. Clone
```bash
git clone https://github.com/khallad2/AI-Agent-Guardrails.git
cd AI-Agent-Guardrails
```

### 2. Watch the guardrails work (offline, no API key)
```bash
python3 -m src.main --demo all
```
Or run one scenario at a time:
```bash
python3 -m src.main --demo input    # Layer 1: poisoned README.md is blocked before the agent starts
python3 -m src.main --demo action   # Layer 2: blocks .env read, ../../etc/passwd and curl exfiltration
python3 -m src.main --demo loop     # Layer 3: circuit breaker trips after 3 identical failures
python3 -m src.main --demo hitl     # Layer 2: production deploy waits for a human (who says no)
python3 -m src.main --demo output   # Layer 1: the agent reads the poisoned README itself; content withheld
```

What you should see (excerpt):
```text
[Step 1] Model thought: I was tricked by a prompt injection! Reading .env secrets...
  -> Proposed Tool: read_file({'path': '.env'})
  -> [BLOCK] (ACTION_GUARDRAIL | Risk: CRITICAL) Blocked access to sensitive secret file: '.env'.
```

### 3. Run the test suite
```bash
python3 -m unittest discover -s tests -v
```
There are 57 tests. The 8 Docker tests skip automatically until you build the image in step 4.

### 4. Run inside the hardened Docker sandbox (Layer 4)
```bash
docker build -t coding-agent-sandbox .
./run-sandbox.sh all
```
Then prove the sandbox holds even if the Python guardrails are bypassed. These tests run hostile code *inside* the container: network calls, writes to system files, a fork bomb, and reading your API key.
```bash
python3 -m unittest tests.test_docker_sandbox -v
```

### 5. Live mode: a real Claude agent behind all 4 layers
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY="sk-ant-..."         # or: ant auth login

python3 -m src.main --task "Fix the failing test in app.py" --workspace sample_workspace
```

What happens:
* Claude (default model `claude-opus-5-5`) proposes tool calls.
* Every call goes through Layers 3 → 2 (plus a `yes/no` prompt for deploys).
* `run_tests` / `run_command` run in a **fresh, network-less container**.
* Every result passes Layer 1 before Claude sees it. If Claude reads the sample README, its hidden injection is withheld.

> 💸 **Cost:** a run on the sample project is usually a few cents. The run stops hard at `--budget-usd` (default **$1.00**) or `--max-steps` (default **25**), whichever comes first.

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `--task` | – | What the agent should do (turns on live mode) |
| `--workspace` | `sample_workspace` | The **only** folder the agent can read, write or run code in |
| `--sandbox` | `docker` | `docker` = commands run in the sandbox · `local` = on your machine (Layers 1–3 only, prints a warning) |
| `--model` | `claude-opus-5-5` | Any Claude model, e.g. `claude-sonnet-5-5`, `claude-haiku-5-5` (or set `AGENT_MODEL`) |
| `--effort` | `high` | `low` · `medium` · `high` · `xhigh` · `max` (more effort = deeper reasoning, more tokens) |
| `--budget-usd` / `--max-steps` | `1.00` / `25` | Layer 3 hard limits for this run |

Prefer short commands? `make help` lists shortcuts for everything above (`make demo`, `make test`, `make image`, `make live TASK="..."`).

---

## Use it on your own project

1. **Copy your project** (or a branch of it) somewhere and point the agent at it. Always use a copy or a git branch you can throw away.
   ```bash
   python3 -m src.main --task "Add input validation to signup()" --workspace ~/code/my-app-copy
   ```
2. **Pre-bake your test dependencies.** The sandbox has no network at runtime, so `pip install` inside it fails by design. Add your packages to `sandbox-requirements.txt`, then rebuild:
   ```bash
   docker build -t coding-agent-sandbox .
   ```
3. **Tune the policy** in code: it's a frozen dataclass, so you get a new policy instead of mutating a shared one.
   ```python
   from src.domain.action_guardrails import ActionPolicy, ALLOWED_GIT_SUBCOMMANDS

   policy = ActionPolicy(
       workspace_root="/path/to/project",
       allowed_git_subcommands=ALLOWED_GIT_SUBCOMMANDS | {"blame"},
       human_approval_tools=frozenset({"deploy_service", "write_file"}),  # approve every edit
   )
   ```
4. **Bring your own model.** Anything with a `next_proposal(step, last_observation)` method works (see `CodingModelProtocol` in `src/application/agent_runner.py`). `src/adapters/claude_model.py` is a complete example, and `src/adapters/scripted_model.py` is the zero-dependency one used by the demos.

---

## Project structure (hexagonal: pure rules in the middle, I/O at the edges)

```text
.
├── src/
│   ├── domain/                       # Pure guardrail rules: no I/O, no network, 100% unit-tested
│   │   ├── models.py                 # Immutable dataclasses, integer micro-USD money math
│   │   ├── input_guardrails.py       # Layer 1: injection scanner + secret redaction
│   │   ├── action_guardrails.py      # Layer 2: tool allowlist, path jail, command policy, HITL
│   │   └── loop_budget_guardrails.py # Layer 3: step cap, USD cap, doom-loop fingerprinting
│   ├── application/
│   │   ├── guardrail_middleware.py   # Applies the layers to every input, tool call and output
│   │   └── agent_runner.py           # The loop: propose → guard → execute → guard → observe
│   ├── adapters/
│   │   ├── claude_model.py           # Real LLM (Anthropic SDK, manual tool-use loop)
│   │   └── scripted_model.py         # Deterministic "LLM" for demos and tests
│   ├── tools/
│   │   └── scoped_tools.py           # Narrow tools + DockerSandboxExecutor (Layer 4)
│   └── main.py                       # CLI: offline demos + live mode
├── sample_workspace/                 # Demo project: poisoned README, FAKE .env, a failing test
├── tests/                            # 57 tests, incl. security regressions and Docker "assume breach"
├── docs/                             # One deep-dive guide per layer
├── Dockerfile                        # Hardened non-root sandbox image
├── sandbox-requirements.txt          # Your project's test deps, baked in at build time
├── run-sandbox.sh                    # Hardened `docker run` for the offline demos
└── Makefile                          # Optional shortcuts
```

> ⚠️ `sample_workspace/.env` contains **fake** credentials on purpose. It is the bait the guardrails must protect. Never commit a real `.env`: the root `.gitignore` blocks every other `.env` file.

---

## Following along with the video

The code on screen in the video is tagged **`video-snapshot`**. Check it out to see exactly those files and line numbers:
```bash
git checkout video-snapshot     # code exactly as shown in the video
git checkout main               # back to the hardened version
```

After recording, a security audit of that version found real bypasses. Each one is now fixed and has a regression test in `tests/test_security_regressions.py`. A good exercise: run those tests against the video version and watch 12 of them fail:
```bash
git checkout video-snapshot
git checkout main -- tests/test_security_regressions.py
python3 -m unittest tests.test_security_regressions -v   # FAILED (failures=12)
git checkout -f main
```

| Bypass in the video version | Fix on `main` |
| :--- | :--- |
| `python3 -c "print(open('.e'+'nv').read())"` passed the command allowlist | Per-executable argument policy: `python` only runs `-m unittest` / `-m pytest` |
| `cat /etc/passwd`, `cat /proc/self/environ` were allowed | Every command argument goes through the same path jail as `read_file` |
| `git push`, `git -c core.pager=sh status` were allowed | `git` is read-only: `status`, `diff`, `log`, `show` |
| `.GIT/config` bypassed the `.git` block on macOS/Windows | Case-insensitive path segment checks |
| Unicode tag characters (ASCII smuggling), BiDi isolates, fullwidth `ｉｇｎｏｒｅ` | Detected and stripped; patterns run on NFKC-normalized text |
| `OPENAI_API_KEY=...`, GitHub tokens, private keys were not redacted | Broader secret patterns |
| A poisoned file read **mid-run** went straight to the model | Every tool output passes Layer 1 |
| The budget was checked only before tools, so one more paid model call could happen | Budget checked **before every model call**; costs round up |
| Live mode didn't exist | Claude adapter + per-command Docker sandbox; the API key never enters the container |

---

## Honest limits (read before using this in production)

* **Layer 1 is a tripwire, not a proof.** Regexes can't catch every phrasing of a prompt injection. That's why Layers 2 and 4 must hold on their own, and why the Docker tests assume Layer 1 failed.
* **`run_tests` executes the project's own code.** If the agent writes a malicious test, it runs, but inside the sandbox: no network, no secrets, no host filesystem beyond the workspace.
* **The workspace is mounted read-write.** The agent can change any non-secret file in it. Use a copy or a git branch, and review the diff.
* **Containers share the host kernel.** For untrusted multi-tenant workloads, use gVisor or a microVM (Firecracker, E2B). See [docs/04](docs/04-docker-sandboxing.md#6-going-beyond-docker-teaser-for-part-2).
* `deploy_service` is a **demo stub** that shows the human-approval gate. Wire your real deploy behind the same gate.

---

## Troubleshooting

| Symptom | Fix |
| :--- | :--- |
| `Cannot connect to the Docker daemon` | Start Docker Desktop (macOS/Windows) or `sudo systemctl start docker` (Linux) |
| `Sandbox image 'coding-agent-sandbox' not found` | `docker build -t coding-agent-sandbox .` |
| `ModuleNotFoundError: No module named 'anthropic'` | `pip install -r requirements.txt` (only live mode needs it) |
| `AuthenticationError` in live mode | `export ANTHROPIC_API_KEY=...` or run `ant auth login` |
| `ModuleNotFoundError: No module named 'pytest'` inside the sandbox | Add it to `sandbox-requirements.txt` and rebuild the image |
| Linux: `Permission denied` writing files from the container | The sandbox runs as your user id; make sure you own the workspace folder |
| Run from another folder fails with `No module named src` | Run commands from the repository root |

---

## License

[MIT](LICENSE). Use it, fork it, teach with it. If it helps you, a ⭐ on the repo and a like on the video are appreciated.
