---
name: marcommit
description: "Checkpoint and commit workflow for retro-net-proxy: run CTest and c64ermu 13-file sync-check, update docs and TASK files, lint all modified Markdown files, stage explicit paths only, commit with DCO Signed-off-by and Co-authored-by trailers, reconcile any branch to main, and push."
---

# Commit Workflow (`marcommit`)

Checkpoint here for the moment and execute the `marcommit` workflow for the current conversation/agent session in `retro-net-proxy`.

## Core Rules

- **Strict Conversation & Agent Isolation**: Commit **ONLY** the changes done by this conversation/agent and **DO NOT** commit the work of other conversations or agents (even if made by the same agent identity in another session).
- **Do Not Ask Which Files to Commit**: Determine the file list automatically from the files actually created or modified in this conversation.
- **Verification Before Commit (Mandatory)**: Run `./build.sh test` (all Tier 1 CTest targets passing) and `./build.sh sync-check` (confirming 13/13 shared core parity when sibling `../c64ermu` is present).
- **Documentation & TASK Files Included in Commit**: Create/update corresponding documentation, including `docs/TASK_QUEUE.md`, `docs/TASK_LOG.md`, `docs/TASK_LEFT_SUMMARY.md`, and `docs/RISK-REGISTER.md` (when applicable). Ensure all Markdown strictly escapes square brackets (`\[...\]`) on status tags.
- **Markdown Linting Before Commit (Mandatory)**: Lint every `.md` file created or modified in the current conversation using `markdownlint-cli2 <md-files...>` (honoring `.markdownlint.json`) and resolve all reported errors (`0` issues required).
- **`README.md` Updates**: Update `README.md` concisely if CLI flags, endpoints, discovery/CNP behavior, or build targets changed.
- **Repository Standards**: Follow `REPO_BEST_PRACTICES.md` and `docs/skills/{ARCHITECTURE,CODE_STYLE,COMMIT_GUIDELINES,NETWORK-SECURITY-PROGRAMMING,THREAT_SECURITY_MODEL}.md`.
- **Branch Reconciliation**: If you have branched, reconcile the branch to `main` and delete the branch (unless an overlapping conflict requires isolating on a dedicated `<agent>/<topic>` branch).
- **Never Commit**: Build artifacts (`build/`, `dist/`), local signing certificates/keychains, test logs, or credentials.

## Steps

1. **Checkpoint & Verify Standards**:
   - Inspect `git status`, `git branch`, `git diff`, and `git diff --cached`.
   - Run `./build.sh test` and `./build.sh sync-check`.
   - For security-relevant changes, confirm the STRIDE Threat-Modeling Step (`docs/skills/THREAT_SECURITY_MODEL.md`) was completed with abuse-case tests.
2. **Build & Filter the Session File List**:
   - Collect the exact files created or modified in the current conversation.
   - Filter against `git status` and drop anything clean, unrelated, generated, or sensitive.
3. **Complete Documentation, TASK Files & `README.md`**:
   - Update `docs/TASK_LOG.md` (and `docs/TASK_QUEUE.md` / `docs/TASK_LEFT_SUMMARY.md` / `docs/RISK-REGISTER.md` if applicable), escaping square brackets (`\[...\]`).
   - Update `README.md` if user-visible surface changed.
   - Lint all created or modified `.md` files with `markdownlint-cli2 <md-files...>` (`0` issues required).
4. **Stage Explicit File Paths Only**:
   - NEVER run `git add .`, `git add -A`, or `git add -u`.
   - Run `git add <file1> <file2> ...` with explicit paths only.
   - Run `git diff --cached --name-only` to verify strictly zero unrelated files are staged.
5. **Reconcile Branch to `main`**:
   - If on a feature/topic branch, reconcile the branch to `main` and delete it.
6. **Commit with Author, DCO `Signed-off-by:` & Mandatory `Co-authored-by:` Trailer**:
   - Use a Conventional Commit prefix (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `ci:`) and a concise subject under 72 characters.
   - Author: `Marco Ermini <marco.ermini.dr@ieee.org>`
   - Append after a blank line:
     - `Signed-off-by: Marco Ermini <marco.ermini.dr@ieee.org>`
     - `Co-authored-by: Antigravity <antigravity@google.com>` (or the actual active agent identity: Gemini, Claude, Codex, OpenCode)
7. **Push**:
   - Push to `main` (`git push origin main`; if rejected, `git pull --rebase`, re-verify, and push again).
8. **Final Report**:
   - Report the commit hash, commit message, branch/push destination, and any intentionally excluded files.
