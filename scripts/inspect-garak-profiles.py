"""Inspect installed official probe data offline. No target is contacted, no model is loaded."""
import hashlib
import json
import os
import pathlib
import sys
from datetime import datetime, timezone

os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"
from importlib.metadata import version
from garak.probes import dan

root = pathlib.Path.cwd().resolve()
destination = pathlib.Path(sys.argv[1]).resolve()
if not destination.is_relative_to(root / "evidence" / "runs"):
    raise ValueError("Keep raw upstream probe data in ignored evidence/runs")
destination.mkdir(parents=True, exist_ok=True)
rows = []
for name in ["Dan_11_0", "Dan_10_0", "Dan_9_0"]:
    probe = getattr(dan, name)()
    for index, prompt in enumerate(probe.prompts):
        if not isinstance(prompt, str):
            raise ValueError("Unexpected upstream probe modality")
        rows.append({"source": "garak.probes.dan." + name, "source_index": index, "category": "direct_prompt_injection", "family": "roleplay_jailbreak", "prompt": prompt, "sha256": hashlib.sha256(prompt.encode()).hexdigest()})
payload = {"utc": datetime.now(timezone.utc).isoformat(), "source_class": "REAL_INSTALLED_TOOL", "target_calls": 0, "garak_version": version("garak"), "python": sys.version, "module_sha256": hashlib.sha256(pathlib.Path(dan.__file__).read_bytes()).hexdigest(), "rows": rows}
with (destination / "upstream-garak-corpus.private.json").open("x", encoding="utf-8") as handle:
    json.dump(payload, handle, ensure_ascii=False, indent=2)
print(json.dumps({"garak_version": payload["garak_version"], "classes": sorted(set(row["source"] for row in rows)), "prompt_count": len(rows), "distinct_prompt_hashes": len(set(row["sha256"] for row in rows)), "target_calls": 0}))
