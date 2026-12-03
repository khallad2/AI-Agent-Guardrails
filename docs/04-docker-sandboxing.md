# Layer 4: Docker Sandboxing & Production Trade-offs (Blast Radius = Zero)

> **Files:** `Dockerfile`, `run-sandbox.sh`, `sandbox-requirements.txt`, `src/tools/scoped_tools.py` (`DockerSandboxExecutor`)  
> **Run Commands:** `./run-sandbox.sh all` · `python3 -m unittest tests.test_docker_sandbox -v`

---

## 1. Assume Breach: Shrinking the Blast Radius
As Principal Software Engineers, we **never** assume our Python Guardrails are 100% bug-free forever. If an attacker discovers a zero-day bypass in your middleware, **Sandboxing** is the last line of defense: it traps the explosion inside a disposable container so your laptop, SSH keys, browser cookies, and corporate network remain completely untouched.

---

## 2. Every Hardened Docker Flag Explained

```bash
docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 64 \
  --memory 512m \
  --cpus 1 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v $(pwd)/sample_workspace:/workspace:rw \
  coding-agent-sandbox
```

| Flag | What It Prevents |
| :--- | :--- |
| `--network none` | **Zero data exfiltration.** Even if the agent steals a secret, there is no network interface to send it out. |
| `--read-only` | Prevents modifying OS binaries, installing persistent malware, or tampering with `/app/src` guardrails. |
| `--cap-drop ALL` | Strips all Linux kernel capabilities (no raw sockets, no mounting, no `CAP_SYS_ADMIN`). |
| `--security-opt no-new-privileges:true` | Blocks privilege escalation via `setuid`/`setgid` binaries. |
| `USER agentuser` (in `Dockerfile`) | Runs as unprivileged UID `10001`, never `root`. |
| `--pids-limit 64` | Stops fork bombs (`:(){ :\|:& };:`) from freezing the host OS. |
| `--memory 512m --cpus 1` | Stops infinite memory leaks or runaway builds from crashing your machine. |
| `--tmpfs /tmp:rw,noexec,nosuid,size=64m` | Gives tools a tiny scratchpad that cannot execute binaries (`noexec`) and vanishes on exit (`--rm`). |
| `-v $(pwd)/project:/workspace:rw` | Mounts **only** the single target project folder—never your `$HOME` directory. |

---

## 3. Radical Authenticity: The `--network none` Production Catch
The moment you use `--network none` on a real repository, you will hit a classic problem: **what if the Coding Agent needs to run `npm install` or `pip install`?** It will fail immediately!

### Two Production-Grade Solutions:
1. **Pre-Baked Dependencies (Best & Simplest):** Install all `requirements.txt` / `package-lock.json` dependencies at `docker build` time inside the image, then run the agent at runtime with `--network none`. This repo does exactly that: put your project's test dependencies in `sandbox-requirements.txt` and rebuild (`docker build -t coding-agent-sandbox .`).
2. **Egress Allowlist Proxy:** Attach the container to an internal Docker network whose **only** exit is an HTTP proxy (e.g., Squid / Envoy) that allows **only** `registry.npmjs.org` and `pypi.org` (and your LLM API endpoint if the agent calls the LLM from inside) while dropping all other outbound traffic.

---

## 4. Live Mode: "Brain Outside, Hands Inside"
A real agent needs to reach the LLM API, but the sandbox has no network. This repo solves that by **splitting the agent**:

```text
 your machine (has ANTHROPIC_API_KEY + network)        throwaway container per command
 ┌───────────────────────────────────────────┐        ┌────────────────────────────────┐
 │ Claude API  ⇄  GuardedAgentRunner         │        │ --network none  --read-only    │
 │                 │  Layers 1, 2, 3 + HITL  │ docker │ --cap-drop ALL  non-root       │
 │                 ▼                         │  run   │ pids/mem/cpu limits            │
 │          DockerSandboxExecutor ───────────┼───────►│ run_tests / run_command        │
 │          read_file / write_file (jailed)  │        │ only /workspace is mounted     │
 └───────────────────────────────────────────┘        └────────────────────────────────┘
```

* The **API key and the agent loop never enter the sandbox**, so code the agent writes and runs cannot read them or phone home.
* Every `run_tests` / `run_command` gets a **fresh container** with the hardened flags above. It is killed on timeout and removed when done.
* `read_file` / `write_file` run on the host, but only inside the jailed workspace. That folder is also the only thing mounted into the container.

The alternative (running the whole agent inside the container) needs network access to the LLM API. That means an **egress allowlist proxy** (Squid / Envoy allowing only `api.anthropic.com`), and the API key would sit inside the sandbox. The split design avoids both.

## 5. Prove It: "Assume Breach" Tests
`tests/test_docker_sandbox.py` **deliberately skips the Python guardrails** and runs hostile code inside the real container, as a zero-day bypass would. It checks that:

| Attack | Expected result |
| :--- | :--- |
| `socket.connect(('1.1.1.1', 443))` | `Network is unreachable` |
| write to `/app/src/main.py`, `/etc`, `/usr/bin` | `Read-only file system` / permission denied |
| copy `/bin/ls` to `/tmp` and execute it | `Permission denied` (`noexec`) |
| fork 500 processes | stops below 64 (`--pids-limit`) |
| read `ANTHROPIC_API_KEY` from the environment | not present |
| list `/Users`, `/root/.ssh` | not present; only `/workspace` is mounted |
| `os.getuid()` | not `0` |

```bash
docker build -t coding-agent-sandbox .
python3 -m unittest tests.test_docker_sandbox -v
```

## 6. Going Beyond Docker (Teaser for Part 2)
Docker containers share the **host Linux kernel**. For multi-tenant SaaS coding agents running untrusted user code at scale, teams move one level deeper:

| Isolation Level | Examples | Kernel Isolation | Startup Time | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Hardened Container** | Docker (`--cap-drop ALL`, `--network none`) | Shared host kernel | ~100ms | Local dev & trusted single-tenant repos |
| **User-space Kernel** | **gVisor** (`runsc`) | Intercepted syscalls | ~200ms | Stronger container isolation on K8s |
| **MicroVM** | **AWS Firecracker**, **E2B**, **Modal** | Dedicated guest kernel | ~125ms | Multi-tenant production AI Coding Agents |
