"""On-disk cache for LLM triage results.

Keyed by a hash of (file contents + the specific finding), so unchanged code
is never re-sent to the model -- this is what makes repeat/CI runs fast and
cheap. The cache is a single JSON file in the working directory.
"""
import hashlib
import json
import os

_DEFAULT = ".vulnhunter_cache.json"


class TriageCache:
    def __init__(self, path=_DEFAULT):
        self.path = path
        self.data = {}
        self._file_hashes = {}
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    self.data = json.load(f)
            except (OSError, json.JSONDecodeError):
                self.data = {}

    def _file_hash(self, fp):
        if fp not in self._file_hashes:
            try:
                with open(fp, "rb") as f:
                    self._file_hashes[fp] = hashlib.sha256(f.read()).hexdigest()[:16]
            except OSError:
                self._file_hashes[fp] = "0"
        return self._file_hashes[fp]

    def key(self, fp, finding):
        raw = "{}|{}|{}|{}".format(self._file_hash(fp), finding.get("rule_id"),
                                   finding.get("line"), finding.get("code"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def get(self, fp, finding):
        return self.data.get(self.key(fp, finding))

    def put(self, fp, finding, result):
        self.data[self.key(fp, finding)] = result

    def save(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False, indent=1)
        except OSError:
            pass
