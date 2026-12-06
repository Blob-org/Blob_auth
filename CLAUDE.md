# Claude Code

## Pre-commit review

Before committing, stage the change and run the `review-changes` skill with the argument `staged`; fix any Blockers it reports first. A hook in `.claude/settings.json` blocks `git commit` until the staged changes have passed that review.
