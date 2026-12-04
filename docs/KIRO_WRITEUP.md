# How Kiro built Pagemaster

This is an account of how Kiro's specs, steering, hooks, MCP support and property-based testing were used in this repository. Every file, test name, commit and route in it is checked against the repository by `scripts/verify_docs.py` (run `python scripts/verify_docs.py`), and `backend/tests/test_docs_references.py` runs the same check in the test suite.

What the repository can prove: which files exist, what each commit changed, what the tests assert. What it cannot prove: chat transcripts, prompts, how long anything took, or which lines a person typed. This document does not claim any of those.

## 1. Timeline

`.kiro/` was part of the very first commit and has changed in six commits since. This table lists them, with what changed under `.kiro/` (from `git log --stat -- .kiro`).

| Commit | Date | Change under `.kiro/` | Message |
| --- | --- | --- | --- |
| `8beac97` | 2026-11-14 | Created `.kiro/specs/pagemaster-core/` (`requirements.md`, `design.md`, `tasks.md`, `tasks.meta.json`), one steering file (pagemaster-standards.md), `.kiro/hooks/pbt-on-save.json` and `.kiro/settings/mcp.json` | "two-way SMS incident response" |
| `a0ea313` | 2026-11-14 | Core spec and the single steering file revised | "TOCTOU tripwire" |
| `5c59fe9` | 2026-11-15 | Core spec and steering revised; `mcp.json` switched to the read-only `mcp_reader` DSN and gained an `autoApprove` list | "header-only webhook auth" |
| `1436142` | 2026-11-24 | Core spec revised (requirements, design, tasks) | "chaos suite and CI" |
| `4977ea7` | 2026-11-24 | The property-test hook now runs with `--hypothesis-profile=dev`; the `autoApprove` entry was corrected from fetch_incident_context to `get_incident_context`, the tool the server actually exposes | "add Hypothesis profiles" |
| `42d3bf8` | 2026-12-03 | Added the `evidence-ui` spec and the two new hooks, split the one steering file into four, and edited the core requirements and tasks | "split steering" |
| `2bc4d56` | 2026-12-04 | Added the `safety-demos` spec | "ROGUE tripwire block" |
| `4aa01a7` | 2026-12-04 | No `.kiro/` change: session isolation, reset, sweep and the Telegram channel | "Telegram channel" |

Two things the table shows plainly. Between `5c59fe9` and `4977ea7` the `autoApprove` list named a tool that did not exist. And the last commit shipped without a spec: `.kiro/specs/` has no entry for the demo isolation or Telegram work, which is a process gap.

## 2. Specs

| Spec | Requirements | Correctness properties | Task checkboxes (done / open) | First commit |
| --- | --- | --- | --- | --- |
| `.kiro/specs/pagemaster-core/` | 13 | 22 (`design.md`) | 76 / 10 | `8beac97` |
| `.kiro/specs/evidence-ui/` | 6 | 3 | 17 / 0 | `42d3bf8` |
| `.kiro/specs/safety-demos/` | 3 | 2 | 14 / 0 | `2bc4d56` |

Each spec has `requirements.md`, `design.md` and `tasks.md`. The core spec also carries `tasks.meta.json`.

The ten open boxes are tasks 31 to 33 of `.kiro/specs/pagemaster-core/tasks.md`. That planned work (demo backend support, the evidence panel, brand cleanup) was built through the `evidence-ui` and `safety-demos` specs instead, with a different design, so those boxes were never ticked. Task 32.3 names a static test file that was never created; the static checks live in `backend/tests/test_evidence_ui.py`.

### Requirement to property to test

The specs are only useful if each property ends up as a test. A sample of the trace:

| Spec | Property | Tests |
| --- | --- | --- |
| core Requirement 3 | Property 1, pager payload invariant | `test_property_1_pager_payload_invariant`, `test_property_1_real_ipv6_is_redacted` |
| core Requirement 5 | Property 4, Tripwire soundness | `test_property_4_tripwire_soundness` |
| core Requirement 5 | Property 9, TOCTOU Tripwire | `test_property_9_toctou_tripwire`, `test_target_host_comes_from_fresh_runbook_not_triage_state` |
| core Requirement 5 (5.3 to 5.5) | Property 5, audit chain and RESOLVED gating | `test_property_5_python_hash_matches_sql_vector`, `test_property_5_any_mutation_detected`, `test_property_5_deletion_detected`, `test_property_5_resolved_requires_all_four_gates` |
| core Requirement 6 | Properties 10, 11 and 13, expiry and reconciliation | `test_property_10_reply_expiry_vs_ttl`, `test_property_11_reconcile_fails_exactly_stale_inflight`, `test_property_13_no_incident_stays_non_terminal_past_timeout` |
| core Requirement 8 | Property 14, page attempt count | `test_property_14_page_attempt_count` |
| core Requirement 9 | Property 17, token cooldown | `test_property_17_issued_tokens_are_unique_among_active_and_cooling` |
| core Requirement 11 | Property 21, live configuration validation | `test_property_21_live_config_validation` |
| `evidence-ui` (6.4, 6.5) | Property 1, tamper detection | `test_evidence_ui_property_1_tamper_detection` |
| `evidence-ui` (6.3) | Property 2, gate derivation | `test_evidence_ui_property_2_gate_derivation` |
| `evidence-ui` (6.8) | Property 3, log redaction | `test_evidence_ui_property_3_log_redaction` |
| `safety-demos` (1.3, 1.5) | Property 1, mismatched targets never execute | `test_property_mismatched_target_host_never_executes` |
| `safety-demos` (2.2) | Property 2, injection phrases are removed | `test_safety_demos_property_2_injection_phrases_are_removed` |

Two design decisions that live in the specs, not only in the code:

- `.kiro/specs/evidence-ui/design.md` makes Tamper a per-session overlay on a copy of the audit rows. The stored chain is never written, which is why other sessions and the audit endpoint keep verifying.
- `.kiro/specs/safety-demos/design.md` records that the BLOCKED page text is sent as fixed text and not run through the sanitiser, because the sanitiser would rewrite tokens that start like a reply code. The text lives in `backend/app/agents/graph.py`.

`.kiro/specs/safety-demos/requirements.md` also says `backend/app/services/tripwire.py` must not change. `test_tripwire_logic_is_untouched` checks that with a string match, which is weaker than reading the git history.

## 3. Steering

| File | Inclusion | What it holds |
| --- | --- | --- |
| `.kiro/steering/product.md` | always | The product, the flow, and the rule that remediation is simulated |
| `.kiro/steering/structure.md` | always | The hexagonal layout and the ports table for `backend/app/agents/ports.py` |
| `.kiro/steering/tech.md` | always | Stack, commands and the testing rule (every property gets a Hypothesis test with `max_examples=200`) |
| `.kiro/steering/safety-invariants.md` | file match: `guardrails.py`, `tripwire.py`, `backend/app/agents/**`, `backend/app/api/**` | Pager invariants, SQL read-only rule, Tripwire TOCTOU rule, webhook authorisation, lifecycle rules, change discipline |

They replaced a single file, pagemaster-standards.md (added in `8beac97`), in commit `42d3bf8`.

Where a steering rule is enforced by something other than the model reading it:

- "Edits to `guardrails.py` or `tripwire.py` need matching test changes" is checked by the `safety-guard` hook (section 4).
- "Every correctness property needs a Hypothesis test" is how `backend/tests/test_properties.py` got its structure.
- The hexagonal rule (no web framework, SMS provider or database driver imports in `backend/app/agents/`) is not enforced by a test. We found no test that scans imports, so that rule relies on review.

## 4. Hooks

| Hook | Trigger | Action |
| --- | --- | --- |
| `.kiro/hooks/pbt-on-save.json` | `PostFileSave` on Python files under `backend/app/agents`, `backend/app/mcp` or `backend/app/services` | Runs `backend/tests/test_properties.py` with the `dev` Hypothesis profile (25 examples per test, set in `backend/tests/conftest.py`) |
| `.kiro/hooks/safety-guard.json` | `PreTaskExec` | Runs `scripts/safety_guard.py`, which exits 2 (blocking the task) when `guardrails.py` or `tripwire.py` changed without a change under `backend/tests/`, or when added lines in non-test files look like secrets |
| `.kiro/hooks/sql-reset-reminder.json` | `PostFileSave` on `database/*.sql` | Asks the agent to remind you that SQL runs only on first volume creation, so you need `docker compose down -v` |

The PBT hook does not watch `backend/app/api/`. Evidence that the hooks worked inside the IDE is not recorded in the repository. For `scripts/safety_guard.py` we ran it by hand on a clean tree (exit 0); no test covers it.

## 5. MCP

`.kiro/settings/mcp.json` registers one server, `pagemaster-telemetry`, which starts `python -m backend.app.mcp.server`. `autoApprove` lists only `get_incident_context`, the one tool the server exposes (`backend/app/mcp/server.py`, a FastMCP server).

The same server serves the application. At triage time `backend/app/services/mcp_client.py` (`McpSubprocessTelemetry`) starts it over stdio, so the server Kiro sees is the server the product runs on. Read-only is enforced twice:

- the server runs fixed, parameterised SQL inside `SET TRANSACTION READ ONLY` against only `v_recent_logs`, `v_service_topology` and `v_approved_runbooks`;
- `database/20_roles.sql` limits the `mcp_reader` role to `SELECT` on those three views.

When the server is slow or unreachable the client returns a DEGRADED result instead of failing the triage.

Tests: `test_stdio_subprocess_degrades_when_db_unreachable`, `test_stdio_timeout_degrades_without_raising` and `test_stdio_spawn_failure_degrades` in `backend/tests/test_mcp_and_summarizer.py`; `test_reseed_recent_logs_uses_fixed_parameterized_sql` in `backend/tests/test_reseed.py`; `test_roles_script_does_not_hardcode_the_database_name` in `backend/tests/test_database_scripts.py`.

For the ROGUE demo, `database/10_schema.sql` gained a `target_host` column on `approved_runbooks`, exposed through `v_approved_runbooks`, so a runbook can be approved yet aimed at another host (commit `2bc4d56`).

Limits: the repository shows the MCP server is configured and used by the app. It does not show Kiro calling the tool during development. `.kiro/settings/mcp.json` holds the development DSN with the default `mcp_reader_dev` password, the same placeholder as `docker-compose.yml`.

## 6. Property-based testing

Hypothesis is configured in `backend/tests/conftest.py`: the `ci` profile (200 examples, the default) and the `dev` profile (25 examples, used by the hook).

`backend/tests/test_properties.py` has 46 test functions, 42 of them Hypothesis `@given` tests with `@settings(max_examples=200, ...)` (the other four are fixed-example checks, such as the Python-versus-SQL hash vector). They cover the 22 core properties (some properties have several tests), the three `evidence-ui` properties and one `safety-demos` property. Other property tests live next to their features, for example `test_property_mismatched_target_host_never_executes` in `backend/tests/test_tripwire_demo.py` and `test_property_only_the_exact_private_pair_is_accepted` in `backend/tests/test_telegram_client.py`.

Beyond single properties:

- `backend/tests/test_lifecycle_state_machine.py` is a stateful Hypothesis test (`TestLifecycleStateMachine`) of the incident lifecycle.
- `backend/tests/test_chaos_scenarios.py` holds one scenario per hardening probe, such as `test_crash_recovery`, `test_page_failure`, `test_double_reply`, `test_duplicate_storm`, `test_dependency_outage` and `test_alert_storm`.
- Meta tests prove the scenarios can fail: `test_meta_crash_scenario_fails_when_the_reaper_does_not_sweep`, `test_meta_cooldown_scenario_fails_when_the_cooldown_is_disabled` and `test_meta_state_machine_fails_without_the_reaper_sweeps`.

### Hardening rounds and their regression tests

Rounds 2 to 4 (`a0ea313`, `5c59fe9`, `1436142`) hardened the first build. The failure modes below come from an adversarial review of that build; the review report is not part of the repository, so what you can check here is the regression tests that now pin each one:

| Failure mode | Regression tests |
| --- | --- |
| A crash left an incident stuck in `TRIAGING` and blocked re-fired alerts | `test_crash_recovery`, `test_reconcile_fails_stale_orphans_and_spares_awaiting_approval` |
| A failed page was treated as sent | `test_page_failure`, `test_three_retryable_failures_fail_the_incident_and_refire_returns_202` |
| Approvals never expired | `test_reply_after_ttl_expires_without_mutation`, `test_reaper_expires_stale_and_spares_fresh` |
| The page offered reply options that did not exist | `test_property_15_page_has_exactly_as_many_codes_as_options` |
| Secrets and fake reply codes reached the pager | `test_known_secret_formats_are_redacted`, `test_reply_lookalikes_are_neutralised` |
| Near-miss replies were ignored silently | `test_parser_accepts_forgiving_forms`, `test_five_parallel_replies_one_execution_losers_already_handled` |
| A local-format on-call number silently locked the engineer out | `test_local_format_number_rejected` |

### A bug the property tests found

While finishing the `safety-demos` work, the full suite failed `test_property_7_short_titles_appear_verbatim`. Hypothesis had found the input token `00`, service `0@0@0@`, empty summary: the sanitiser left an `@` fragment that rejoined the page into something that looked like an address, and the page fell back to `INC-00 Reply: 00-1, 00-2` with no titles. It reproduced on the previous commit, so it was an existing bug, not something the new work introduced. The fix is in `format_pager_payload` in `backend/app/services/sanitizer.py` and is described in the message of commit `2bc4d56`.

## 7. Spec to code to test for the newest features

| Feature | Spec | Main files | Tests |
| --- | --- | --- | --- |
| Evidence Panel, Tamper, pager UI fixes | `.kiro/specs/evidence-ui/` | `frontend/index.html`, `backend/app/api/demo.py` | `backend/tests/test_evidence_ui.py` |
| ROGUE and INJECT demos | `.kiro/specs/safety-demos/` | `backend/app/services/telemetry_adapters.py`, `backend/app/services/sanitizer.py`, `backend/app/services/llm_summarizer.py`, `database/30_demo_seed.sql` | `backend/tests/test_tripwire_demo.py` |
| Demo isolation, reset, sweep, Telegram | none (see section 1) | `backend/app/services/demo_sessions.py`, `backend/app/services/telegram_client.py`, `backend/app/api/demo.py` | `backend/tests/test_demo_isolation.py`, `backend/tests/test_telegram_client.py`, `backend/tests/test_telegram_setup.py` |

## 8. Known gaps

- No spec for the demo-isolation and Telegram work, and tasks 31 to 33 of the core spec are open.
- The hexagonal import rule has no automated test; the `safety-guard` hook has none either.
- The Docker image, the Postgres checkpointer, the Redis adapter and live Africa's Talking sending have not been exercised end to end, and 33 tests need a real Postgres and Redis (`TEST_DATABASE_URL`, `TEST_REDIS_URL`) and are skipped without them.
- The Telegram client and `scripts/telegram_setup.py` were tested against a fake Bot API only.
- `mypy --strict backend/app` is clean; `mypy backend` over the test files still reports three old errors in `backend/tests/test_expiry.py` and `backend/tests/test_properties.py`.

## 9. Check it yourself

```bash
git log --stat -- .kiro                      # section 1
pytest backend/tests/test_properties.py -q   # section 6
python scripts/verify_docs.py                # every path, test, commit and route in README.md and this file
```
