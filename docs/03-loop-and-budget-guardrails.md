# Layer 3: Loop & Budget Guardrails (The Wallet Circuit Breaker)

> **File:** `src/domain/loop_budget_guardrails.py`  
> **Demo Command:** `python3 -m src.main --demo loop`

---

## 1. The `200 OK` Silent Infinite Loop & Compound Token Trap
When traditional software hits an infinite loop, it usually spikes CPU or crashes loudly.  
When an **AI Coding Agent** hits an infinite loop (edits a file → test fails → apologizes → retries the same fix → test fails again), **every HTTP request returns `200 OK`**. Your dashboards look green while your API bill explodes.

Worse: LLM APIs are **stateless**. On every turn, the agent resends the **entire growing conversation history**:
* Turn 1: `5,000` input tokens
* Turn 2: `10,000` input tokens
* Turn 3: `15,000` input tokens
* Turn 20: `100,000` input tokens → **Cumulative input tokens scale quadratically $O(N^2)$!**

---

## 2. The 3 Circuit Breakers Implemented in Layer 3

1. **Hard Step Ceiling (`max_steps = 15`):**
   Unconditionally halts the agent loop after `N` turns—no matter how politely the model asks for "just one more try."
2. **Per-Run USD Budget Cap (Integer Micro-USD Math):**
   Tracks exact spend per run in integer `micro_usd` (`1_000_000 micro_usd == $1.00`, avoiding IEEE-754 float drift like `0.1 + 0.2 != 0.3`). The moment `spent_micro_usd >= max_budget_micro_usd`, the Circuit Breaker trips. Costs are rounded **up** (ceiling division): a guardrail may over-count, never under-count.
3. **Doom-Loop Detector (Tool-Call Fingerprinting):**
   Every failed tool call is hashed deterministically:
   ```python
   SHA - 256({"tool": call.tool_name, "args": call.args})
   ```
   If the agent repeats the **exact same failing tool call 3 times in a row**, the Circuit Breaker trips immediately instead of burning through the remaining steps and budget. A successful tool call resets the consecutive failure streak.

---

## 3. Check the Breaker *Before* Paying
A model call is what costs money. The runner runs `middleware.check_budget()` **before every model call**, not only before tool execution. When the limit is hit, the next (paid) request is never sent. In `--demo loop` you can see it: step 4 shows the breaker tripping with the model never called.

In live mode the prices come from the model you choose (e.g. Claude Opus 5.5 at $4 / $20 per million input/output tokens), and the cap is set per run:
```bash
python3 -m src.main --task "Fix the failing test" --budget-usd 0.50 --max-steps 15
```

## 4. Production Backstop
Always combine in-code Circuit Breakers with **Provider-Level Hard Spending Limits** (e.g. workspace spend limits in the Claude Console, or your cloud provider's billing alerts) as your final financial safety net.
