# 🛡️ Guarded AI Coding Agent (Guardrails + Docker Sandbox)

A production-inspired, **zero-dependency Python + Docker** reference implementation demonstrating how to safely run an autonomous **AI Coding Agent** on **Auto Mode** without risking stolen `.env` secrets, wiped databases, or runaway API bills.

> **Golden Rule:** *The LLM Proposes. Deterministic Code Disposes.*  
> Prompts are **not** security controls. Every guardrail in this project runs **outside the LLM** as strict, unit-tested code—wrapped inside an isolated Docker Sandbox.

---

## 🏗️ Defense-in-Depth Architecture

```mermaid
flowchart LR
    Ext["Untrusted File / PR<br/>(README.md, Issue)"] --> L1["Layer 1: Input Guardrails<br/>(Unicode, HTML Injection, Redaction)"]
    L1 --> LLM["AI Coding Model<br/>(Proposes Tool Call)"]
    LLM --> L3["Layer 3: Loop & Budget<br/>(Max Steps, Micro-USD Cap, Doom-Loop)"]
    L3 --> L2["Layer 2: Action Guardrails<br/>(Path Jail, Secret Block, Allowlist, HITL)"]
    L2 -->|ALLOW| Tools["Scoped Tools<br/>(read_file, write_file, run_tests)"]
    L2 -->|BLOCK / DENY| Feedback["PermissionError -> Model"]
    Tools --> L4["Layer 4: Docker Sandbox<br/>(--network none, --read-only, --cap-drop ALL)"]
```

---

## 📚 Dedicated Technical Deep-Dive Guides

Each layer of the video (`@Khallad-tech`) has its own focused technical Markdown guide:

1. **[01 — Input Guardrails](docs/01-input-guardrails.md):** Blocking Indirect Prompt Injection (HTML comments, invisible Unicode / *Rules File Backdoor*) and redacting secrets before they reach an external LLM API.
2. **[02 — Action Guardrails & Scoped Tools](docs/02-action-guardrails.md):** Narrow tool design, `os.path.realpath` path containment (blocking `../` and symlink escapes), `.env`/SSH protection, command allowlists, and Human-in-the-Loop (HITL) approval gates.
3. **[03 — Loop & Budget Guardrails](docs/03-loop-and-budget-guardrails.md):** Defeating the `200 OK` Silent Infinite Loop and the Compound Token Trap using integer micro-USD budget caps and SHA-256 Doom-Loop fingerprinting.
4. **[04 — Docker Sandboxing & Production Trade-offs](docs/04-docker-sandboxing.md):** Shrinking the Blast Radius with hardened Docker flags, solving the `--network none` + `npm/pip install` production catch, and comparing Docker vs. Firecracker/E2B MicroVMs.

---

## 🚀 Quickstart (Zero API Keys Required)

### 1. Run All 4 Live Video Demos Locally
```bash
python3 -m src.main --demo all
```
Or run a specific scenario on camera:
```bash
python3 -m src.main --demo input   # Layer 1: Catches hidden HTML comment in sample_workspace/README.md
python3 -m src.main --demo action  # Layer 2: Blocks .env read, ../../etc/passwd, and curl exfiltration
python3 -m src.main --demo loop    # Layer 3: Trips Circuit Breaker on 3 identical failing test loops
python3 -m src.main --demo hitl    # Layer 2: Pauses production deploy for Human-in-the-Loop approval
```

### 2. Run the Automated Security Test Suite
```bash
python3 -m unittest discover -s tests -v
```

### 3. Run Inside the Hardened Docker Sandbox (Layer 4)
```bash
chmod +x run-sandbox.sh
./run-sandbox.sh all
```

---

## 📂 Project Structure (Hexagonal Separation)

```text
guarded-coding-agent/
├── src/
│   ├── domain/                       # Pure, side-effect-free guardrail rules
│   │   ├── models.py                 # Immutable dataclasses & integer micro-USD math
│   │   ├── input_guardrails.py       # Layer 1: Injection & secret scanner
│   │   ├── action_guardrails.py      # Layer 2: Path jail, secret block, allowlist, HITL
│   │   └── loop_budget_guardrails.py # Layer 3: Circuit Breaker & Doom-Loop detector
│   ├── application/
│   │   ├── guardrail_middleware.py   # Orchestrates Layers 1, 2, and 3
│   │   └── agent_runner.py           # Autonomous loop: Propose -> Dispose -> Execute
│   ├── tools/
│   │   └── scoped_tools.py           # Narrow workspace-only tools
│   └── main.py                       # Live CLI demo runner
├── sample_workspace/                 # Safe demo repo with poisoned README.md & fake .env
├── tests/                            # Full unit & integration security test suite
├── docs/                             # Dedicated Markdown technical guides
├── Dockerfile                        # Hardened non-root sandbox image
└── run-sandbox.sh                    # Hardened `docker run` launcher
```
