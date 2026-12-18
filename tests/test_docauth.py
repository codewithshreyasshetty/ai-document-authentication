import copy, json, unittest
from pathlib import Path
from docauth import ValidationEngine, validate_application
from docauth.audit import AuditLog
from docauth.validation import verhoeff_valid, mask_pan, mask_aadhaar

SAMPLES = Path(__file__).parent.parent / "samples"
valid = json.loads((SAMPLES / "valid.json").read_text())
suspicious = json.loads((SAMPLES / "suspicious.json").read_text())
review = json.loads((SAMPLES / "review.json").read_text())
codes = lambda r: {x["code"] for x in r["reasons"]}

class TestValidation(unittest.TestCase):
    def test_valid_approved(self):
        r = validate_application(copy.deepcopy(valid))
        self.assertEqual(r["decision"], "approve"); self.assertEqual(r["risk_score"], 0)
    def test_suspicious_rejected(self):
        r = validate_application(copy.deepcopy(suspicious))
        self.assertEqual(r["decision"], "reject"); self.assertGreaterEqual(r["risk_score"], 65)
    def test_expired_goes_to_review_or_reject(self):
        r = validate_application(copy.deepcopy(review))
        self.assertIn("DOCUMENT_EXPIRED", codes(r)); self.assertNotEqual(r["decision"], "approve")
    def test_missing_fields(self):
        r = validate_application({})
        self.assertIn("MISSING_FIELD", codes(r)); self.assertEqual(r["decision"], "reject")
    def test_not_an_object(self):
        self.assertEqual(validate_application([1, 2])["decision"], "reject")
    def test_bad_pan_and_email(self):
        app = copy.deepcopy(valid); app["pan"] = "123"; app["email"] = "nope"
        self.assertTrue({"BAD_PAN", "BAD_EMAIL"} <= codes(validate_application(app)))
    def test_aadhaar_checksum(self):
        self.assertTrue(verhoeff_valid("234567890124"))
        self.assertFalse(verhoeff_valid("234567890125"))
        app = copy.deepcopy(valid); app["aadhaar"] = "234567890125"
        self.assertIn("AADHAAR_CHECKSUM", codes(validate_application(app)))
    def test_name_mismatch(self):
        app = copy.deepcopy(valid); app["name_on_document"] = "Zebra Xylophone"
        self.assertIn("NAME_MISMATCH", codes(validate_application(app)))
    def test_date_consistency(self):
        app = copy.deepcopy(valid); app["expiry_date"] = "2020-01-01"
        c = codes(validate_application(app))
        self.assertTrue({"EXPIRY_BEFORE_ISSUE", "DOCUMENT_EXPIRED"} & c)
    def test_underage(self):
        app = copy.deepcopy(valid); app["date_of_birth"] = "2020-01-01"
        self.assertIn("UNDERAGE", codes(validate_application(app)))
    def test_masking_never_leaks_full_ids(self):
        r = validate_application(copy.deepcopy(valid))
        blob = json.dumps(r)
        self.assertNotIn(valid["pan"], blob); self.assertNotIn(valid["aadhaar"], blob)
        self.assertEqual(mask_pan("ABCPR1234F"), "AB*****F")
        self.assertEqual(mask_aadhaar("234567890124"), "XXXX-XXXX-0124")
    def test_explainable_reasons(self):
        r = validate_application(copy.deepcopy(suspicious))
        self.assertTrue(all(x["message"] and x["weight"] > 0 for x in r["reasons"]))
        self.assertIn("REJECT", r["explain"])

class TestAuthenticity(unittest.TestCase):
    def test_duplicate_detection(self):
        e = ValidationEngine()
        e.process(copy.deepcopy(valid))
        r = e.process(copy.deepcopy(valid))
        self.assertIn("DUPLICATE_DOCUMENT", codes(r))
    def test_duplicate_identity(self):
        e = ValidationEngine(); e.process(copy.deepcopy(valid))
        app = copy.deepcopy(valid); app["declared_income"] = 999
        self.assertIn("DUPLICATE_IDENTITY", codes(e.process(app)))
    def test_fingerprint_stable_and_sensitive(self):
        a = validate_application(copy.deepcopy(valid))["fingerprint"]
        b = validate_application(copy.deepcopy(valid))["fingerprint"]
        app = copy.deepcopy(valid); app["full_name"] = "Changed"
        self.assertEqual(a, b)
        self.assertNotEqual(a, validate_application(app)["fingerprint"])
    def test_suspicious_pattern(self):
        app = copy.deepcopy(valid); app["issuer"] = "Dummy Test Authority"
        self.assertIn("SUSPICIOUS_PATTERN", codes(validate_application(app)))

class TestAudit(unittest.TestCase):
    def test_chain_verifies(self):
        e = ValidationEngine()
        for s in (valid, review, suspicious): e.process(copy.deepcopy(s))
        self.assertEqual(e.audit.verify(), (True, None))
    def test_tamper_detected(self):
        log = AuditLog(); log.append({"decision": "approve"}); log.append({"decision": "reject"})
        log.entries[0]["decision"] = "reject"  # silent edit
        ok, bad = log.verify(); self.assertFalse(ok); self.assertEqual(bad, 0)
    def test_deletion_detected(self):
        log = AuditLog()
        for i in range(3): log.append({"n": i})
        del log.entries[1]
        self.assertFalse(log.verify()[0])
    def test_jsonl_roundtrip(self):
        log = AuditLog(); log.append({"a": 1}); log.append({"b": 2})
        self.assertTrue(AuditLog.from_jsonl(log.to_jsonl()).verify()[0])

if __name__ == "__main__":
    unittest.main()
