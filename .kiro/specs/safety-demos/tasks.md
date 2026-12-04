# Implementation Plan: Safety Demos

- [x] 1. Data
  - [x] 1.1 `target_host` column and view column in `database/10_schema.sql`. _Requirements: 1.2_
  - [x] 1.2 ROGUE and INJECT rows in `database/30_demo_seed.sql`; MCP server query, `RunbookOption`, `DEMO_SERVICES`. _Requirements: 1.1, 2.1_
  - [x] 1.3 In-memory ROGUE and INJECT data in `telemetry_adapters.py`. _Requirements: 1.1, 2.1_
- [x] 2. Backend behaviour
  - [x] 2.1 BLOCKED confirmation text in `graph.py`. _Requirements: 1.4_
  - [x] 2.2 Injection phrase removal in `sanitizer.py`. _Requirements: 2.2_
  - [x] 2.3 3 second total cap and fallback in `llm_summarizer.py`. _Requirements: 2.4, 2.5_
- [x] 3. Frontend
  - [x] 3.1 ROGUE and INJECT buttons, crimson status, BLOCKED hold, `BLOCKED` gate. _Requirements: 1.6_
- [x] 4. Tests
  - [x] 4.1 `backend/tests/test_tripwire_demo.py` including the Hypothesis property. _Requirements: 1, 2, 3.1_
  - [x] 4.2 Sanitiser property in `backend/tests/test_properties.py`. _Requirements: 3.2_
- [x] 5. Checkpoint: `pytest backend/tests -q` and `mypy --strict backend/app` pass; in a browser, ROGUE then approving ends `BLOCKED_BY_TRIPWIRE` with a verified chain.
