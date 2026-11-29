# Operator guide

CloudScope is a **read-only** AWS identity and attack-path analyser for local use. It defaults to **fixture mode**: synthetic scenarios with no cloud credentials and no internet egress. **AWS mode** is off unless you enable it explicitly.

## 1. Start the stack (fixture mode)

You need Docker with Compose v2, plus Python 3 to generate secrets.

```bash
./scripts/demo.sh
```

The script:

1. Creates `.env` from `.env.example` with freshly generated secrets (it never overwrites an existing `.env`).
2. Builds and starts the stack.
3. Waits for `/api/readyz`.
4. Seeds the demo workspaces. Each demo password is printed **once**.

Open <http://127.0.0.1:8080>.

**If you change `WEB_PORT`**, also set `CLOUDSCOPE_ALLOWED_ORIGINS=http://127.0.0.1:<port>`. State-changing requests, sign-in included, are refused from any origin that is not listed.

| Task | Command |
|---|---|
| Stop | `docker compose down` |
| Reset all data | `docker compose down -v` (deletes the database volume) |
| Create a user | `docker compose run --rm api python -m app.cli create-user --email you@example.org --name "You"` (password prompted) |
| Create a workspace | `docker compose run --rm api python -m app.cli create-workspace --name "Team" --slug team --owner-email you@example.org` |
| Health | `curl http://127.0.0.1:8080/api/readyz` and `/api/capabilities` (`read_only: true`, `aws_mode`) |

There is no self-signup. Owners add existing users to their workspace from **Settings**.

## 2. Analyse a synthetic account

1. **Accounts → Register account.** Choose a scenario (s1–s6), or upload a fixture bundle. Uploads are untrusted: they are validated, size- and depth-limited, restricted to read-only operations and scanned for secret-shaped values.
2. **Analyse… → Run preflight.** CloudScope shows the account ID, role ARN and regions it would analyse *before* collecting anything.
3. **Type the account ID** to start the run. A preflight is valid for 10 minutes. Each workspace may start 10 runs per hour, and each account may have only one run active at a time.
4. **Read the results.**
   * **Analysis Runs:** coverage and collection errors. A denied or throttled call makes the run *partial*.
   * **Findings:** observed evidence is kept apart from inference.
   * **Not assessed:** never counted as passed.
   * **Attack Paths:** the step list, and an optional graph view.
5. **Reports.** Download `report.json`, `report.md` or the `finding-exchange v1` document. To compare two runs of the same AWS account, choose a base run. Every export is audited.

## 3. AWS mode (optional, operator-enabled)

AWS mode has been verified against botocore Stubber responses only, never a live account. Read [aws/aws-mode.md](aws/aws-mode.md) before enabling it. In short:

1. **Create the target role** in the account to analyse:
   * attach the documented read-only policy ([aws/cloudscope-readonly-policy.json](aws/cloudscope-readonly-policy.json): explicit `Get*`/`List*`/`Describe*` actions only);
   * add a trust policy that names CloudScope's source account and the ExternalId that CloudScope shows for that account.
2. **Give CloudScope's source identity only `sts:AssumeRole`** on that role ([aws/source-identity-policy.json](aws/source-identity-policy.json)).
3. **Enable AWS mode** in `.env.aws` (git-ignored):
   * `CLOUDSCOPE_AWS_MODE_ENABLED=true`;
   * `CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS=<12-digit IDs>`;
   * `CLOUDSCOPE_AWS_SOURCE_ACCOUNT_ID`.
4. **Start the stack with the override:** `docker compose -f docker-compose.yml -f docker-compose.aws.yml up -d`.

Every AWS call is constrained four ways:

* the role's own policy;
* an inline session policy (the same document);
* a 15-minute session;
* a botocore hook that refuses any operation not on the allowlist.

CloudScope never stores AWS credentials. The ExternalId is derived from `CLOUDSCOPE_SECRET_KEY`, so rotating that key changes every ExternalId.

## 4. What CloudScope will not do

* It changes nothing in a cloud account. There is no "fix" action: remediation is prose plus example JSON.
* It does not collect secrets, credential reports, login profiles, object contents or parameters.
* It is not a compliance certification. "No findings" does not mean "secure". See [limitations.md](limitations.md).

## 5. Troubleshooting

| Symptom | Cause |
|---|---|
| Sign-in refused with 403 | The browser origin is not in `CLOUDSCOPE_ALLOWED_ORIGINS` (common after changing `WEB_PORT`). |
| "Too many runs started in this workspace" | 10 runs per hour per workspace. Wait, or use another workspace. |
| A run is *partial* | Some calls were denied, throttled or truncated. Open the run to see the codes. Affected checks are *not assessed*. |
| A run is *failed: worker_restarted* | The API restarted mid-run. Start the run again. |
| AWS preflight fails | The account is not allowlisted, the role ARN is wrong, the ExternalId doesn't match, or the identity differs. The preflight shows the error code, never the message. |
