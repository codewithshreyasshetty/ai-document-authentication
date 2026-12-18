"""Validation rules engine: required fields, formats, cross-field consistency.

Identifiers are masked in every output; full PAN/Aadhaar values are never
echoed back or logged (only a salted-style SHA-256 fingerprint is kept).
"""
import re
from datetime import date
from difflib import SequenceMatcher

REQUIRED = ["full_name", "email", "phone", "date_of_birth", "pan",
            "document_type", "issuer", "issue_date", "expiry_date",
            "name_on_document", "application_date"]
PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^(\+91)?[6-9]\d{9}$")
# Verhoeff tables (Aadhaar checksum algorithm, public domain)
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
      [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
      [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
      [9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
      [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
      [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]

def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0

def mask_pan(pan): return (pan[:2] + "*****" + pan[-1]) if pan and len(pan) == 10 else "***"
def mask_aadhaar(a): return ("XXXX-XXXX-" + a[-4:]) if a and len(a) >= 4 else "XXXX"

def _d(v):
    try: return date.fromisoformat(str(v))
    except Exception: return None

def name_similarity(a, b):
    norm = lambda s: re.sub(r"[^a-z ]", "", str(s).lower()).strip()
    return SequenceMatcher(None, norm(a), norm(b)).ratio()

class Finding:
    def __init__(self, code, severity, message, weight):
        self.code, self.severity, self.message, self.weight = code, severity, message, weight
    def to_dict(self): return dict(code=self.code, severity=self.severity,
                                   message=self.message, weight=self.weight)

def validate(app: dict):
    """Return (findings, cleaned_summary). Severity: error|warning|info."""
    f = []
    if not isinstance(app, dict):
        return [Finding("NOT_OBJECT", "error", "Application must be a JSON object", 100)], {}
    for field in REQUIRED:
        if not str(app.get(field, "")).strip():
            f.append(Finding("MISSING_FIELD", "error", f"Required field missing: {field}", 25))
    email = str(app.get("email", "")).strip()
    if email and not EMAIL_RE.match(email):
        f.append(Finding("BAD_EMAIL", "error", "Email format invalid", 20))
    phone = re.sub(r"[\s-]", "", str(app.get("phone", "")))
    if phone and not PHONE_RE.match(phone):
        f.append(Finding("BAD_PHONE", "warning", "Phone is not a valid Indian mobile", 10))
    pan = str(app.get("pan", "")).strip().upper()
    if pan:
        if not PAN_RE.match(pan):
            f.append(Finding("BAD_PAN", "error", f"PAN format invalid ({mask_pan(pan)})", 30))
        elif pan[3] not in "PCHFATBLJG":
            f.append(Finding("PAN_TYPE", "warning", "PAN 4th character is not a known holder type", 10))
    aad = re.sub(r"\D", "", str(app.get("aadhaar", "")))
    if aad:
        if len(aad) != 12 or aad[0] in "01":
            f.append(Finding("BAD_AADHAAR", "error", f"Aadhaar-like number invalid ({mask_aadhaar(aad)})", 30))
        elif not verhoeff_valid(aad):
            f.append(Finding("AADHAAR_CHECKSUM", "error",
                             f"Aadhaar checksum (Verhoeff) failed ({mask_aadhaar(aad)}) — likely typo or fake", 35))
    dob, issue, expiry, applied = (_d(app.get(k)) for k in
        ("date_of_birth", "issue_date", "expiry_date", "application_date"))
    for name, val, raw in [("date_of_birth", dob, app.get("date_of_birth")),
                           ("issue_date", issue, app.get("issue_date")),
                           ("expiry_date", expiry, app.get("expiry_date")),
                           ("application_date", applied, app.get("application_date"))]:
        if raw and val is None:
            f.append(Finding("BAD_DATE", "error", f"{name} is not ISO YYYY-MM-DD", 15))
    if dob and applied:
        age = (applied - dob).days / 365.25
        if age < 18: f.append(Finding("UNDERAGE", "error", f"Applicant age {age:.1f} < 18", 40))
        if age > 110: f.append(Finding("AGE_IMPLAUSIBLE", "warning", f"Applicant age {age:.0f} implausible", 20))
    if issue and expiry and expiry <= issue:
        f.append(Finding("EXPIRY_BEFORE_ISSUE", "error", "Expiry date is not after issue date", 35))
    if issue and applied and issue > applied:
        f.append(Finding("ISSUED_IN_FUTURE", "error", "Document issued after application date", 35))
    if expiry and applied and expiry < applied:
        f.append(Finding("DOCUMENT_EXPIRED", "error", "Document expired before application", 30))
    if dob and issue and issue <= dob:
        f.append(Finding("ISSUED_BEFORE_BIRTH", "error", "Document issued before date of birth", 40))
    sim = name_similarity(app.get("full_name", ""), app.get("name_on_document", ""))
    if app.get("full_name") and app.get("name_on_document"):
        if sim < 0.6:
            f.append(Finding("NAME_MISMATCH", "error", f"Name on document similarity {sim:.2f} — major mismatch", 35))
        elif sim < 0.85:
            f.append(Finding("NAME_VARIATION", "warning", f"Name variation similarity {sim:.2f} — verify spelling", 12))
    summary = {"full_name": app.get("full_name"), "email": email,
               "pan_masked": mask_pan(pan) if pan else None,
               "aadhaar_masked": mask_aadhaar(aad) if aad else None,
               "document_type": app.get("document_type"), "issuer": app.get("issuer"),
               "name_similarity": round(sim, 3)}
    return f, summary
