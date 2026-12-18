"""Risk scoring + explainable decision: approve / review / reject."""
import os
from .validation import validate
from .authenticity import anomaly_checks
from .audit import AuditLog

REVIEW_AT = int(os.environ.get("DOCAUTH_RISK_REVIEW_THRESHOLD", "30"))
REJECT_AT = int(os.environ.get("DOCAUTH_RISK_REJECT_THRESHOLD", "65"))

class ValidationEngine:
    def __init__(self):
        self.registry = {"fingerprints": {}, "identities": {}}
        self.audit = AuditLog()

    def process(self, app: dict, register=True) -> dict:
        findings, summary = validate(app)
        extra, fp, ik = anomaly_checks(app, self.registry)
        findings += extra
        risk = min(100, sum(x.weight for x in findings))
        hard = [x for x in findings if x.severity == "error"]
        if risk >= REJECT_AT or len(hard) >= 3:
            decision = "reject"
        elif risk >= REVIEW_AT or hard:
            decision = "review"
        else:
            decision = "approve"
        result = {
            "decision": decision, "risk_score": risk,
            "fingerprint": fp, "summary": summary,
            "reasons": [x.to_dict() for x in sorted(findings, key=lambda x: -x.weight)],
            "explain": (f"Risk {risk}/100 -> {decision.upper()}: " +
                        ("; ".join(x.message for x in findings) or "all checks passed")),
        }
        if register:
            self.registry["fingerprints"].setdefault(fp, summary.get("email"))
            self.registry["identities"].setdefault(ik, fp)
        entry = self.audit.append({"fingerprint": fp, "decision": decision,
                                   "risk_score": risk,
                                   "codes": [x.code for x in findings]})
        result["audit_seq"] = entry["seq"]
        result["audit_hash"] = entry["hash"]
        return result

def validate_application(app: dict) -> dict:
    return ValidationEngine().process(app)
