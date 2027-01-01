## Summary

<!-- Briefly describe what changed and why. -->

## Checks

- [ ] `ruff check .`
- [ ] `mypy vaultproxy`
- [ ] `pytest` (note any skipped tests and why)
- [ ] `python eval/e2e/run_e2e_leaks.py` (when touching proxy routes, masking, restoring, or destination gating)
- [ ] `bash scripts/smoke.sh` (when touching server/CLI behavior)

## Safety & Honesty Checklist

- [ ] Fake/synthetic data only; any token-shaped test strings are built from concatenated fragments
- [ ] No raw prompts, replies, tool arguments, or matched values logged or written to disk
- [ ] Defaults unchanged (or noted in `CHANGELOG.md` with migration steps)
- [ ] Docs updated for any changed flag/behavior without claiming anything is "secure", "complete", or "guaranteed"
- [ ] Unverified areas (such as live provider APIs or untested platforms) are stated explicitly
