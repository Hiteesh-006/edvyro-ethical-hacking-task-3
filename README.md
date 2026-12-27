# EdVyro Ethical Hacking — Task 3: OWASP Web Testing Lab

This repository contains the completed deliverables for **Task 3: OWASP Web Testing Lab**, performed against the local **Vidyanta Notice Board** practice target (`127.0.0.1:4871`).

## Scope & Safety
- **Target:** Vidyanta Notice Board (`practice-target`, Node.js/Express)
- **Environment:** Strictly isolated local lab bound to `127.0.0.1:4871` (verified via `scripts/check-isolation.js`)
- **Testing Rules:** Minimal, harmless proofs only; fictional lab/test accounts only; no modifications made to original target source files (verified via `scripts/baseline.js verify`)

## Executive Summary
All 18 test cards across Authentication, Access Control, Input Handling, Security Headers, and Logging were executed and documented, alongside one verified access-control check (`POST /notices`).

| Severity | Count |
|---|---|
| **Critical (20–25)** | 5 |
| **High (12–16)** | 7 |
| **Medium (6–10)** | 6 |
| **Low (1–5)** | 0 |
| **Total Confirmed Findings** | **18** |
| **Tested & Not Vulnerable** | **1** (`POST /notices` — returns `403 Forbidden` for students) |

## Repository Contents
- **`findings-workbook.xlsx`** — Complete Test Log (all 18 cards + 1 extra control), Findings sheet (`F-01` to `F-18`) with Likelihood × Impact scoring, OWASP Top 10 (2021) coverage, and Summary tabs.
- **`web-testing-findings.pdf`** — Full findings report detailing scope, methodology, business impact, root causes, and specific remediations.
- **`proofs.test.js`** — Automated Node.js proof tests (`18/18` currently failing against the unpatched app, ready to validate fixes in Task 4).
- **`evidence/`** — Minimal, redacted evidence files:
  - `proofs-before.txt` — Full output of the 18 failing proof tests.
  - `isolation-check.txt` — Verified localhost-only binding (local network IPs redacted).
  - `F-09.txt`, `F-12.txt`, `F-15.txt`, `F-17.txt` — Redacted HTTP/command proof snippets.

## Verification Status (Pre-Remediation)
- **Isolation Check:** Passed (`127.0.0.1:4871` only)
- **Baseline Integrity:** Passed (`0` original source files modified; only `test/proofs.test.js` added)
- **Smoke Tests (`npm test`):** `10/10` passed
- **Proof Tests (`node --test test/proofs.test.js`):** `18/18` failed as expected (proving vulnerabilities exist before Task 4 fixes)
