# Implementation Plan: Evidence UI

- [x] 1. Branding and licence
  - [x] 1.1 Replace the brand text in `frontend/index.html`, set the title, clean `README.md` and `.kiro/specs/pagemaster-core/tasks*`, update `LICENSE` to 2026. _Requirements: 1.1, 1.2, 1.3_
- [x] 2. Backend
  - [x] 2.1 Add `DEMO_MODE` to `Settings`, `AppServices.demo_mode`, `.env.example` and `docker-compose.yml`. _Requirements: 6.5, 6.6_
  - [x] 2.2 Add `secret_required` to `ReadinessReport` and set it in `health.py`. _Requirements: 3.1, 3.2_
  - [x] 2.3 Add `LlmSummarizer.source_for`, `AppServices.raw_logs` / `summary_source` and wire them in `container.py`. _Requirements: 6.7_
  - [x] 2.4 Add the evidence, tamper and restore routes to `backend/app/api/demo.py`. _Requirements: 6.2 to 6.9_
- [x] 3. Frontend
  - [x] 3.1 LCD wrapping, two-column status grid, focus rings, live regions, labels. _Requirements: 2.1 to 2.4, 5.1 to 5.3_
  - [x] 3.2 Hide the secret field unless `/readyz` says `secret_required: true`. _Requirements: 3.1, 3.3_
  - [x] 3.3 Hold `INC-XX RESOLVED` on the LCD for 3 seconds. _Requirements: 4.1, 4.2_
  - [x] 3.4 Collapsible Evidence Panel with events, gates, chain badge, Tamper / Restore, logs vs page. _Requirements: 6.1 to 6.7_
- [x] 4. Tests
  - [x] 4.1 `backend/tests/test_evidence_ui.py`: routes, session scope, 404s, `/readyz` field, static frontend checks. _Requirements: 1 to 6_
  - [x] 4.2 Properties 1 to 3 in `backend/tests/test_properties.py`. _Requirements: 6.3, 6.4, 6.8_
  - [x] 4.3 Headless browser check at 390 px and 1280 px (no horizontal scroll, no mid-word breaks, Tamper flips the badge).
- [x] 5. Checkpoint: `pytest backend/tests -q`, `mypy --strict backend/app`, case-insensitive search for the former brand returns nothing.
