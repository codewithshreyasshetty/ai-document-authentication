"""Tamper-evident audit log: each entry hash-chains to the previous one.
Editing, deleting or reordering any entry breaks verification."""
import hashlib, json

GENESIS = "0" * 64

def _hash(entry):
    canon = json.dumps({k: entry[k] for k in sorted(entry) if k != "hash"},
                       sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canon.encode()).hexdigest()

class AuditLog:
    def __init__(self): self.entries = []
    def append(self, event: dict) -> dict:
        entry = dict(event)
        entry["seq"] = len(self.entries)
        entry["prev_hash"] = self.entries[-1]["hash"] if self.entries else GENESIS
        entry["hash"] = _hash(entry)
        self.entries.append(entry)
        return entry
    def verify(self):
        prev = GENESIS
        for i, e in enumerate(self.entries):
            if e.get("seq") != i or e.get("prev_hash") != prev or e.get("hash") != _hash(e):
                return False, i
            prev = e["hash"]
        return True, None
    def to_jsonl(self):
        return "\n".join(json.dumps(e, sort_keys=True) for e in self.entries)
    @classmethod
    def from_jsonl(cls, text):
        log = cls()
        log.entries = [json.loads(l) for l in text.splitlines() if l.strip()]
        return log
