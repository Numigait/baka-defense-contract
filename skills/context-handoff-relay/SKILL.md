---
name: context-handoff-relay
description: Factual session-handoff relay pattern preventing context loss before automatic compaction or across multi-session AI coding work. Maintains a concise 5-block checkpoint file silently at 40%, 60%, and 80% context thresholds.
---

# Context Handoff Relay Pattern (`context-handoff-relay`)

A lightweight checkpoint protocol that prevents silent amnesia, metric drift, and repeated work during long multi-turn AI sessions.

## When to Trigger

1. **On explicit command (`/handoff`)**: whenever the user requests a handoff summary or switches to a fresh session.
2. **Silently at context thresholds (`40%`, `60%`, `80%`)**: a lightweight pre-invocation hook monitors token utilization against the compaction window and injects a silent reminder to refresh `HANDOFF_LATEST.md` in place without interrupting the user's conversation or forcing a premature restart.
3. **Never overwrite mid-flight in read-only / plan mode**: skip file writes when operating in read-only review mode.

## Fixed 5-Block Checkpoint Structure (`HANDOFF_LATEST.md`)

Keep the checkpoint short, scannable, and strictly factual:

1. **Active Scope & Current Verdict**: one-paragraph statement of the exact goal, current state, and active constraints.
2. **Ratified Decisions & Permanent Rejections**: explicit list of user choices already settled (including options permanently ruled out so the next session never re-opens closed debates).
3. **Verified Facts, Metrics & File Hashes**: exact tool-verified numbers (test counts, runtimes, exit codes) and modified file paths with full 32-hex MD5 or 64-hex SHA-256 digests. Never truncate hashes or copy numbers from memory.
4. **Exact Next Step**: the single concrete action to run immediately on resume, including any running background tasks or pending subagents.
5. **Open Risks & `Unverified` List**: closed list of every item not yet checked by a tool run in the current session.

## Non-Negotiable Hygiene Rules

- **Zero secrets**: never write API keys, tokens, passwords, account identifiers, or private personal endpoints into the handoff file.
- **Zero fabricated verification**: never write "tests passing" or "audit complete" without an executed tool result proving it; otherwise mark the item `Unverified`.
- **Overwrite in place, archive durably if needed**: update `HANDOFF_LATEST.md` in the active session workspace; copy to a persistent project folder (for example `docs/handoffs/<task-slug>.md`) when work spans beyond session retention windows.
- **Silent updates stay invisible**: refresh the checkpoint before sending the final reply so the user always sees their actual answer last.
