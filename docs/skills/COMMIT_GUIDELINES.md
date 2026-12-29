# Retro Net Proxy Commit Guidelines (`marcommit`)

1. **Never Auto-Commit:** Leave working-tree edits uncommitted until explicitly asked (`marcommit` / commit).
2. **Strict Conversation Scope:** Stage only explicit file paths touched in the current conversation (`git add <file1> <file2> ...`). Never run `git add .`, `git add -A`, or `git add -u`. Audit `git diff --cached --name-only` before committing.
3. **Verification Before Commit:**
   - Run `./build.sh test` (all Tier 1 CTest targets passing).
   - Run `./build.sh sync-check` (confirm 13/13 shared core parity when sibling `../c64ermu` is present).
   - Confirm STRIDE abuse-case tests exist for any security-relevant change.
4. **Documentation & Markdown Lint:** Update `docs/TASK_LOG.md` (and `TASK_QUEUE.md`, `TASK_LEFT_SUMMARY.md`, `RISK-REGISTER.md`, `README.md` as applicable). Escape square brackets (`\[...\]`) on status badges and lint every modified `.md` file with `markdownlint-cli2` (`0` issues required).
5. **Commit Format, DCO & Trailer:** Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `ci:`), author `Marco Ermini <marco.ermini.dr@ieee.org>`, DCO `Signed-off-by: Marco Ermini <marco.ermini.dr@ieee.org>`, and mandatory `Co-authored-by:` trailer matching the agent identity.
