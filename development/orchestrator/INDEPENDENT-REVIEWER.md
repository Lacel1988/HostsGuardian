# Mandatory managed Independent Reviewer

The existing `python -m orchestrator.managed` accepts `--review-plan`.
Without it G1–G4 can run, but mandatory G5 completion is BLOCKED. This separately
authorized integration is not another scheduler, task state machine or ledger.

## Boundary

- Original G1/G2 approval still gates Developer dispatch. A **separate reviewed
  review plan** is checked before any Developer operation. No new Developer
  shell operation is allowed.
- After successful G4 and live G5 verification, while VERIFYING, the parent
  consumes the single review opportunity before starting the process. The same
  G3 deadline/cancellation covers dispatch, pipe waits, validation and sealing.
  No retry, auto-fix, recovery, budget reset or terminal task reopening exists.
- A fresh `codex app-server --stdio` uses the pinned isolated CODEX_HOME and
  pinned installed executable. The adapter never copies/reads auth contents.
  OAuth belongs to the CLI. API/provider environment is not inherited.
- Effective config, ChatGPT account, global **and thread-scoped** MCP/connector
  inventories, plugin activation and returned thread permissions must pass before
  the one `turn/start`. A complete empty inventory is required. Unexpected tools
  or approval requests abort. Only MXC, read-only, network-off and never-approve
  are accepted. No transport/provider fallback or raw RPC/token logging.
- The trusted parent supplies the sealed packet and Developer result/G4 inline;
  no Reviewer tools are needed or permitted. The parent alone writes the existing
  ledger. REVIEW_START/REVIEW_RESULT bind task, authorization, operation, source,
  packet, execution and structured answer. G5 validates the embedded material and
  seals a review_identity in the existing completion certificate.
- Reviewer PASS/FAIL/INCONCLUSIVE is a professional verdict. FAIL, INCONCLUSIVE,
  absent/stale/misbound review, fixture origin and unproven independence block G5.
  Every reviewed completion, including diff-check, requires separate G6 operator
  ACCEPT/REJECT. G4/G5 evidence is never replaced by the Reviewer.

## Mandatory workflow policy

`hg-mandatory-independent-review-v1` is enforced before COMPLETE, during G5
finalization, and again in the read-only certificate verifier. The completion
schema is `hg-managed-completion-v2`; the summary and certificate bind the exact
workflow policy. Certificate `review_identity` covers the entire review record;
`independence_identity` covers its `hg-reviewer-independence-v1` receipt. Legacy,
missing/unknown policy and review-free certificates are BLOCKED even with a
matching caller-provided digest. Unanchored valid evidence is UNKNOWN, not PASS.
The read-only report explicitly sets `workflow_approval=false` and `g6=PENDING`.

The receipt is emitted by the trusted parent from the separate Popen process and
accepted thread/turn responses. It binds different positive Developer/Reviewer
PIDs, separate thread/turn IDs, actual Task ID, operation/source binding, packet,
Developer result/G4, Reviewer result, approved config and executable hashes.
A role name or `evidence_origin=live` string alone is insufficient. This remains
the existing trusted-process/caller-anchor model, not a signature, hardware
attestation or proof of organizational/model-provider independence. External
writers and a malicious trusted parent remain outside that security boundary.

G6 still uses the original separate operator record and exact certificate digest;
it cannot accept anything before mandatory G5 PASS. Its former review-free
diff-check exception no longer applies. Valid review alone never means ACCEPT.
No auto-repair, retry or new model call is introduced by this policy.

## Reviewed inputs

### Offline per-run configuration preparation

`--prepare-reviewer <reviewed-setup.json>` prepares a fresh packet and isolated
runtime using the existing managed CLI. Supply the normal `--profile`,
`--request`, `--authorization`, and `--artifacts <approved-existing-parent>`.
This mode checks G1/G2 but never dispatches Developer/Reviewer processes, creates
an execution budget, authenticates, or supplies G5/G6 approval. It cannot be mixed
with `--inspect`, `--budget`, `--review-plan`, or retry authorizations.

The reviewed setup has exactly these fields:

```json
{
  "schema": "hg-reviewer-run-preparation-v1",
  "id": "separate-reviewed-review-authorization",
  "input_origin": "operator-reviewed",
  "binding_identity": "<current worker.operation_binding SHA-256>",
  "evidence_refs": ["<actual operator authorization reference>"],
  "run_directory": "<fresh direct child of the approved artifacts parent>",
  "packet_source": "<sealed external input packet directory>",
  "manifest_sha256": "<SHA-256 of that packet's manifest.json>",
  "template_plan": {}
}
```

Replace the empty `template_plan` placeholder with a full existing review-plan
object (the schema below), not a filename; its configuration and
executable pins must pass the existing isolation validator. It supplies settings,
not authorization for the new operation. The fresh authorization above must
match the current source/operation binding. All paths must be local, canonical,
external to source/Git metadata and free of links/reparse points; output must be
inside the caller-approved parent and must not overlap the input/template.

The preparer creates `run_directory/packet`, `run_directory/runtime/config.toml`,
and `run_directory/review-plan.json`. It reads only the sealed input text and the
pinned template config/executable. The generated permission profile keeps
`:root=deny`, `:minimal=read`, network disabled, and only the exact new packet
readable. Previous packet access becomes deny; the new runtime's `auth.json` is
explicitly denied. No parent-directory, wildcard, or runtime-home read grant is
added. The complete generated plan/config/packet is validated before returning.
Existing and partial run directories are never reused, repaired, or overwritten.

No authentication content is read, copied, linked, or created. The new runtime
therefore still needs separately authorized supported Codex authentication before
live use; preparation success is not an authentication or E2E readiness claim.
Authentication setup must leave the pinned config unchanged. The existing
`account/read` check remains mandatory at Reviewer startup.

After reviewing the generated pins and establishing authentication, separately
authorize execution with `--review-plan run_directory/review-plan.json`, a fresh
G3 budget, and `--artifacts run_directory/evidence` (not the preparation root).
The existing pre-dispatch validator rechecks all paths/pins. Keep the approved
parent operator-owned without concurrent external writers; filesystem checks
retain the existing point-in-time/TOCTOU limitations, not an OS sandbox for the
trusted Python parent. The preparer does not add a durable global replay registry
or prevent unrelated direct callers from writing their own manually prepared plans.

Append `--review-plan <external-plan.json>` to the original managed invocation,
with its `--profile`, `--request`, `--authorization`, `--budget` and fresh external
`--artifacts`. A plan has exactly these fields:

```json
{
  "schema": "hg-independent-review-v1",
  "id": "separate-operator-reviewed-dispatch-id",
  "input_origin": "operator-reviewed",
  "binding_identity": "<hash of canonical worker.operation_binding(operation)>",
  "package": "<canonical absolute external packet directory>",
  "manifest_sha256": "<hash of manifest.json bytes>",
  "codex_home": "<canonical absolute isolated authenticated CODEX_HOME>",
  "config_sha256": "<hash of its config.toml bytes>",
  "executable": "<canonical absolute installed codex.exe>",
  "executable_sha256": "<hash of codex.exe bytes>",
  "evidence_refs": ["<separate operator-reviewed approval reference>"]
}
```

Hashes are lowercase SHA-256. The ID differs from the Developer approval ID.
The binding includes original profile/source/operation/authorization, not just
HEAD. The existing trusted-process G1/G2 assertion model applies, not signatures.
The parent supplies the actual Task ID and verifies its echo in the response.

The flat packet contains manifest.json and only its listed UTF-8 text files,
without BOM, links, reparse points or hard links. Manifest:

```json
{
  "schema": "hg-independent-review-v1",
  "revision": "<approved full baseline HEAD>",
  "source_identity": "<exact expected post-Developer source identity>",
  "files": [{"name": "source.txt", "sha256": "<hash of exact file bytes>"}]
}
```

The packet is sealed/reviewed before dispatch. An edit needs its expected
post-state packet; a stale pre-edit packet is not silently accepted. G4, actual
post-source and packet identities must agree before and after review. Packet,
home, executable and artifacts are external to all source worktrees/Git metadata;
packet, home and ledger must not overlap.

Config selects `windows.sandbox='mxc'`, `default_permissions='reviewer'`,
`approval_policy='never'`, `forced_login_method='chatgpt'`, disabled web search,
apps/plugins, and every external feature in `reviewer.DISABLED` false. Reviewer
extends `:read-only`, with `:root=deny`, `:minimal=read`, only the exact packet
directory read, all other entries deny, including the isolated home's auth.json.
Network is off. Legacy sandbox keys, custom providers/transport and extra profiles
are rejected. Preparing/re-pinning inputs does not authorize a new model call.

## Contract, verification and limitations

reviewer.schema.json is fixed JSON Schema `hg-independent-review-v1`, extending
the real pilot fields with task/binding/packet/execution hashes and reference
hashes. The dependency-free validator implements all keywords used in this fixed
schema; it is not a general JSON Schema library. Duplicate/nonfinite JSON,
unknown fields, missing quotes, invalid lines/revision/hashes and another task's
answer fail closed. Formal correctness does not prove semantic correctness.

The historical standalone ChatGPT/MXC pilot remains genuine external evidence.
Managed negative tests retain `evidence_origin=fixture` and must BLOCK. Positive
policy tests explicitly simulate the complete live-record/receipt shape in
temporary fixtures (`tests/mandatory_review_fixture.py`); the simulated `live`
field is not a claim of real execution. No fixture run proves live managed model
acceptance or new OS sandbox enforcement. No new live call is authorized here.

The Python parent is trusted, as in G1/G2; installed Codex/MXC and the OS provide
isolation. This adapter itself does not provision ACLs, firewalls or authentication.
The existing Codex process starts a separate ephemeral Reviewer thread and
turn under the bound read-only permissions. This path has no role-account logon
or scheduled task. The Operator's native Windows authentication and protected
decision records remain part of G6.
Checks are point-in-time, not repository locks; external writers can race them.
G3 remains cooperative around filesystem/process-start work. Consumption is per
live worker/task/ledger, not a durable global replay registry. The full AI
review/fix cycle counter and GOV-REC-01 recovery remain unimplemented. Changed
relevant inputs require renewed approval/targeted validation, not blanket reruns.
# Review-only continuation

The separate `managed --review-only AUTH --authorization-sha256 SHA --review-plan PLAN
--budget BUDGET` entry point accepts an externally pinned operator authorization.
On Windows it requires the existing Operator identity and a protected output parent.
Use it only under separate authorization for a new run. The original ledger must
have a trusted, independently retained SHA-256 and end in `REVIEW_START` followed
by a terminal failure from VERIFYING. The existing ledger validator checks the
Developer and G4 prefix. The continuation checks the live worktree identity and
index before and after review.

The authorization schema is `hg-review-continuation-v1`. Supply `id` and
`operator_ref`, canonical `parent_ledger` and `parent_sha256`, `parent_task_id`,
a new 32-digit lowercase hex `run_id`, and an unused canonical `output` directory
named after that ID. Supply the canonical JSON hashes `plan_identity` and
`budget_identity`. The existing Reviewer plan uses the new authorization ID,
includes the operator reference in its evidence references, and pins the hash of
the original binding plus the new authorization under `continuation` (omitting
only `plan_identity` to avoid a circular hash). Use a bounded G3 budget with one
attempt and retry disabled. Keep the consumed output directory even on failure.

The separate `review-receipt.json` names both runs, their ledger hashes and the
inherited G4 and new review identities. Verify it by adding
`--verify-receipt-sha256 SHA` with the externally retained receipt hash to the
same command. This verifies both ledgers offline. G6 remains PENDING. The output
directory provides one-time consumption at the approved path under the trusted
operator boundary. Its preservation and the integrity of the external anchors
are operational requirements.
