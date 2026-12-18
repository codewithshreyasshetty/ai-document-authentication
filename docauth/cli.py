"""CLI: python -m docauth.cli validate samples/valid.json [more.json ...]
       python -m docauth.cli demo"""
import json, sys
from pathlib import Path
from .engine import ValidationEngine

def main(argv=None):
    argv = argv or sys.argv[1:]
    if not argv or argv[0] not in ("validate", "demo"):
        print(__doc__); return 2
    files = argv[1:] if argv[0] == "validate" else sorted(
        str(p) for p in Path(__file__).parent.parent.glob("samples/*.json"))
    engine, rc = ValidationEngine(), 0
    for path in files:
        try:
            app = json.loads(Path(path).read_text())
        except Exception as e:
            print(f"{path}: INVALID JSON ({e})"); rc = 1; continue
        r = engine.process(app)
        print(f"\n{path}\n  decision={r['decision'].upper()} risk={r['risk_score']}/100 "
              f"fingerprint={r['fingerprint'][:16]}… audit_seq={r['audit_seq']}")
        for reason in r["reasons"]:
            print(f"  [{reason['severity']}] {reason['code']}: {reason['message']} (+{reason['weight']})")
        if not r["reasons"]: print("  all checks passed")
    ok, bad = engine.audit.verify()
    print(f"\nAudit chain: {'VERIFIED' if ok else f'TAMPERED at seq {bad}'} "
          f"({len(engine.audit.entries)} entries)")
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
