"""Authenticity checks: fingerprint, duplicates, anomaly patterns."""
import hashlib, json, re
from .validation import Finding

def fingerprint(app: dict) -> str:
    """SHA-256 of canonical application content (identifiers hashed, not stored raw)."""
    canon = json.dumps(app, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canon.encode()).hexdigest()

def identity_key(app: dict) -> str:
    raw = "|".join(str(app.get(k, "")).strip().lower()
                   for k in ("pan", "aadhaar", "email", "phone"))
    return hashlib.sha256(raw.encode()).hexdigest()

SUSPICIOUS = [r"test|dummy|sample|fake|example", r"^(.)\1{4,}$",
              r"12345|00000|99999", r"lorem|asdf|qwerty"]

def anomaly_checks(app: dict, registry: dict):
    """registry: fingerprint -> first_seen_id, identity_key -> fingerprint."""
    if not isinstance(app, dict):
        return [], fingerprint({"invalid": str(app)}), fingerprint({})
    f, fp, ik = [], fingerprint(app), identity_key(app)
    if fp in registry.get("fingerprints", {}):
        f.append(Finding("DUPLICATE_DOCUMENT", "error",
                         "Exact duplicate of a previously submitted document", 45))
    elif ik in registry.get("identities", {}):
        f.append(Finding("DUPLICATE_IDENTITY", "warning",
                         "Same identity identifiers seen with different document content", 25))
    for field in ("full_name", "issuer", "name_on_document"):
        val = str(app.get(field, ""))
        if any(re.search(p, val, re.I) for p in SUSPICIOUS):
            f.append(Finding("SUSPICIOUS_PATTERN", "warning",
                             f"{field} contains a suspicious placeholder pattern", 18))
    income = app.get("declared_income")
    if income is not None:
        try:
            income = float(income)
            if income < 0: f.append(Finding("NEGATIVE_INCOME", "error", "Declared income negative", 20))
            if income > 10_000_000_000: f.append(Finding("INCOME_IMPLAUSIBLE", "warning",
                                          "Declared income implausibly large — verify source", 15))
        except (TypeError, ValueError):
            f.append(Finding("BAD_INCOME", "warning", "Declared income is not numeric", 10))
    text = str(app.get("document_text", ""))
    if text:
        if len(text) < 40:
            f.append(Finding("DOC_TEXT_TOO_SHORT", "warning", "Extracted document text suspiciously short", 12))
        if app.get("issuer") and str(app["issuer"]).lower() not in text.lower():
            f.append(Finding("ISSUER_NOT_IN_DOC", "warning", "Issuer name not found in document text", 15))
    return f, fp, ik
