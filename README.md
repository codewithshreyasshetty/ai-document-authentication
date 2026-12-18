# AI-Powered Application Validation and Document Authentication

An explainable validation + authenticity engine for applications and identity
documents — Python **standard library only**, zero dependencies, plus an
animated browser demo (`index.html`, client-side JS mirroring the logic).

> ⚠️ Synthetic demonstration. This is **not** real government verification
> (no UIDAI/NSDL/DigiLocker calls), does not prove a document is genuine, and
> must not be used to accept/reject real people. All sample data is invented.

## What it does
- **Intake:** JSON applications (CLI files or the web form).
- **Validation rules engine** (`docauth/validation.py`): required fields,
  email / Indian mobile formats, PAN format + holder-type check,
  Aadhaar-like 12-digit **Verhoeff checksum**, ISO dates, age ≥ 18, and
  cross-field consistency (expiry > issue, issued ≤ application, not expired,
  issued after birth, name-on-document similarity).
- **Authenticity** (`docauth/authenticity.py`): SHA-256 document fingerprint,
  exact-duplicate and duplicate-identity detection, suspicious placeholder
  patterns, implausible income, issuer-not-in-document-text checks.
- **Risk + decision** (`docauth/engine.py`): weighted findings → risk 0–100 →
  **approve** (<30) / **review** (≥30 or any hard error) / **reject**
  (≥65 or ≥3 hard errors), with human-readable reasons for every point.
- **Tamper-evident audit log** (`docauth/audit.py`): hash-chained entries;
  editing, deleting or reordering any entry breaks `verify()`.
- **Privacy:** PAN/Aadhaar are masked in all output (`AB*****F`,
  `XXXX-XXXX-0124`); full identifiers are never echoed or logged — only hashes.

## Architecture
```
application JSON ─▶ validation.py ─▶ authenticity.py ─▶ engine.py ─▶ decision + reasons
                         │                 │                └─▶ audit.py (hash chain)
                         └─ formats/dates  └─ fingerprint/duplicates/anomalies
index.html: same checks in vanilla JS, animated risk gauge, sample loader
```

## Run it
```bash
python3 -m docauth.cli demo                      # all 3 samples
python3 -m docauth.cli validate samples/valid.json
python3 -m unittest discover -s tests -v         # 20 tests
# demo UI: open index.html (or serve the folder with any static host / GitHub Pages)
```

## Measured results (2026-12-19, this machine)
- **20/20 tests pass** (validation, checksum, masking, duplicates, audit
  tamper/deletion detection, edge cases incl. non-object input).
- Sample outcomes: valid → **APPROVE, risk 0**; expired document →
  **REVIEW, risk 30**; suspicious → **REJECT, risk 100** (12 findings).
- Throughput: **1,000 applications in 0.084 s** (~12k/sec) including audit
  chaining; audit chain verified after 1,000 entries.
- Secret scan: no hardcoded keys/secrets; `.env` gitignored, `.env.example`
  holds placeholders only (optional risk thresholds).

## Limitations & production path
- Format/checksum checks catch typos and crude fakes, not forged documents.
- Real deployment needs: DigiLocker/UIDAI/NSDL verification APIs with consent,
  OCR + document forensics (MRZ, hologram, template matching), liveness/face
  match, persistent encrypted registry, authN/authZ, rate limiting, PII
  retention policy, and human review for every non-approve decision.
- Risk weights are hand-tuned heuristics, not a trained model; calibrate on
  labelled outcomes and audit for bias before any real use.
