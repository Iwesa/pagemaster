# Requirements Document: Evidence UI

## Introduction

The pager simulator in `frontend/index.html` gains a branding change, layout and accessibility fixes, and a collapsible Evidence Panel. The panel shows why an incident reached its state: the audit events, the four resolution gates, the SHA-256 chain status and the redacted telemetry behind the page. New server routes live in `backend/app/api/demo.py` and exist only when `DRY_RUN=true`. Remediation stays simulated.

## Requirements

### Requirement 1: Branding and licence

**User Story:** As a maintainer, I want the device branded as Pagemaster only, so that no third-party brand appears in the repository.

#### Acceptance Criteria
1. THE `frontend/index.html` brand bar SHALL read `PAGEMASTER // ADVISOR-1` and its `<title>` SHALL contain the same text.
2. A case-insensitive search of the working tree (excluding `.git` and `.venv`) for the former vendor brand SHALL return no match, including in `README.md` and `.kiro/`.
3. THE `LICENSE` copyright line SHALL read `Copyright (c) 2026 Pagemaster Contributors`.

### Requirement 2: LCD layout and wrapping

**User Story:** As a user on a phone or a desktop, I want the LCD text to wrap cleanly, so that I can read it without scrolling sideways.

#### Acceptance Criteria
1. THE LCD message SHALL use `overflow-wrap: break-word` and SHALL NOT use `word-break: break-all`.
2. `overflow-wrap: anywhere` SHALL apply only to elements marked as hashes or tokens (`.hash`, `.tok`).
3. THE incident status list SHALL be a two-column CSS grid (service and error code, then state).
4. AT viewport widths of 390 px and 1280 px THE page SHALL have no horizontal scroll and no word broken across lines outside `.hash` and `.tok` elements.

### Requirement 3: Secret field visibility

1. THE alert-secret label and input SHALL be hidden unless `GET /readyz` returns `secret_required: true`.
2. `GET /readyz` SHALL include `secret_required: true` only when `ALERT_WEBHOOK_SECRET` is configured, and SHALL omit the field otherwise.
3. WHEN the field is hidden THE UI SHALL send no alert `Authorization` header.

### Requirement 4: Confirmation hold

1. WHEN a new confirmation page `INC-<TOKEN> RESOLVED` appears in the dry-run outbox THE LCD SHALL show it for 3 seconds, regardless of incident selection or polling.
2. Confirmations already present when the page loads SHALL NOT be replayed.

### Requirement 5: Focus and live regions

1. EVERY button, input and toggle SHALL show a visible focus ring on keyboard focus (`:focus-visible`).
2. THE LCD message, incident list, connection status, chain badge and gate list SHALL be `aria-live="polite"` regions. THE clock SHALL NOT be inside a live region.
3. EVERY input SHALL have an associated `<label>`.

### Requirement 6: Evidence Panel

**User Story:** As a reviewer, I want evidence next to the pager, so that I can check the incident outcome without reading logs.

#### Acceptance Criteria
1. THE panel SHALL sit to the right of the pager at 900 px and wider (below it on narrower screens) and SHALL collapse and expand with a toggle button that sets `aria-expanded`.
2. (a) THE panel SHALL list the selected incident's audit events in `seq` order with event type, a hash prefix and a redacted payload summary. Reply tokens SHALL NOT appear.
3. (b) THE panel SHALL show a checklist of `tripwire_passed`, `step_executed`, `confirmation_sent` and `audit_committed`.
4. (c) THE panel SHALL show a badge `CHAIN VERIFIED` or `CHAIN BROKEN`, computed by the server with `verify_chain` over the stored records on every poll.
5. (c) WHEN `DEMO_MODE=true` (and `DRY_RUN=true`) THE panel SHALL show a Tamper button that mutates one audit row of the selected incident for the caller's session only, after which the badge SHALL read `CHAIN BROKEN`. A Restore button SHALL undo it. Other sessions and the stored data SHALL be unaffected.
6. WHEN `DEMO_MODE` is not `true` THE tamper routes SHALL return 404 and the button SHALL NOT render.
7. (d) THE panel SHALL show the redacted raw telemetry lines next to the page text, the page's GSM-7 septet count out of 160, and a badge `AI` or `RULE` for how the summary was produced.
8. Raw log lines SHALL have emails, IPv4/IPv6 addresses and bearer tokens removed before leaving the server.
9. THE evidence route SHALL return 404 outside dry-run mode.
