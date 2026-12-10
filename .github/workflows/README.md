# PR matrix checks

Preserve `github.repository_owner == 'aws'` guards. This checks the repository running the workflow, not the PR contributor's fork. Give each PR gate a unique, stable caller name (for example, `tests PR matrix`). List only the changed job families' PR jobs in the caller's `needs`, not every job or any push-only sibling. Call `require-matrix-success.yml` with `results: ${{ toJSON(needs.*.result) }}` and use `if: ${{ always() && github.repository_owner == 'aws' && github.event_name == 'pull_request' }}` so a failed or skipped dependency cannot silently skip the gate. The gate passes only when every listed job succeeds.

## Rollout

1. Land the gates against the original full job coverage, before reducing any matrix. If a split PR job is introduced later, add its dependency in the same change that defines it, never before.
2. Observe a real PR run. Check that the gate follows its dependencies and that non-success does not pass. Use the PR's Checks tab or `gh pr checks <PR> --json name,state,workflow` to see the check GitHub actually reports; verify the exact name in the ruleset picker rather than inferring it from YAML.
3. Add the verified gates as required checks, then retire only the old matrix contexts they subsume. Keep all unrelated requirements.
4. Land the reductions. Check that a PR schedules the intended smoke rows and that a push to `main` still schedules the full matrix. Do not disable gates or add dummy green checks during the transition.

Local lint: `actionlint .github/workflows/require-matrix-success.yml`.
