# Wirebeam Agent Guidelines

Always-active workspace rules for agents working in this repository.

## Post-Push & Post-Release GitHub Actions Verification (Required)

Applies to all workflows in `.github/workflows/`:
- `ci.yml`
- `e2e.yml` (`Cross-Platform E2E`)
- `release.yml` (`Release`)
- `security.yml`

After every `git push` (to a branch or tag):

1. **List all triggered runs** for the pushed commit SHA:
   ```sh
   gh run list --commit "$(git rev-parse HEAD)" --json databaseId,workflowName,status,conclusion,url
   ```
2. **Wait for all triggered runs to finish** (use scheduled check-ins rather than long shell `sleep` loops), then inspect every job's status and conclusion:
   ```sh
   gh run view <run-id> --json status,conclusion,jobs --jq '{status, conclusion, jobs: [.jobs[] | {databaseId, name, status, conclusion}]}'
   ```
3. **Handle every non-success job (`failure`, `cancelled`, `timed_out`) before finishing the task:**
   - Fetch failed logs and check-run annotations:
     ```sh
     gh run view <run-id> --log-failed
     gh api repos/workrr-ai/wirebeam/check-runs/<job-id>/annotations --jq '.[] | {annotation_level, message}'
     ```
   - **Code, config, or test failure:** Diagnose the root cause, fix it locally, run `cd client && cargo test --workspace` and `cd control-plane && npm test`, commit, push, and re-verify all triggered workflows until green.
   - **Transient GitHub runner outage or capacity cancellation** (e.g., macOS arm64 runner not acquired): Re-run failed jobs once with:
     ```sh
     gh run rerun <run-id> --failed
     ```
     If GitHub's runner pool is still constrained after the re-run, report the exact annotation and run URL clearly instead of looping indefinitely.

Never declare a push or release complete while any triggered workflow has an uninvestigated failure.

## Project & Deploy Guardrails

- **Open-Core / Paywall Boundary (Strict):** All paywalled features (**Pro**, **Fleet**, and **Enterprise**) — including their API routes, D1 migrations, Stripe billing logic, and dashboard UI plugins — **MUST** live exclusively in the private `wirebeam-cloud` repository (`/Users/shawnbure/Development/wirebeam-cloud`) behind the `CLOUD_PRO` Service Binding (`forwardToCloudPro`). Never place paywalled business logic, paywalled D1 tables/migrations, or paywalled UI inside the public MIT `wirebeam` repository.
- **Test before pushing:**
  - Rust client workspace: `cd client && cargo test --workspace`
  - Control plane: `cd control-plane && npm test`
- **Client releases vs. local testing:** During development and testing, build and install the client locally (e.g. `./client/macos/build-app.sh --arch arm64` into `/Applications/Wirebeam.app`) instead of cutting a full cross-platform release. Do **not** tag `v*` or release all clients via GitHub Actions until the user has verified all affected clients are updated and explicitly confirms we are releasing (not testing).
- **Cloudflare Workers deployment:** Use `wrangler` (in `control-plane/`). When control-plane API changes affect cross-platform E2E tests, deploy both production (`npx wrangler deploy`) and dev (`npx wrangler deploy --env dev`) before or alongside pushing so `dev.wirebeam.io` stays in sync.
- **Security & privacy:** Never commit secrets, API tokens, or `admin-plane/` (must remain gitignored from the public repository).
