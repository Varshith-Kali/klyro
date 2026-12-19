"""Source-linked conformance siblings, never replacements for original samples."""
import collections
import hashlib
import json
import pickle
import re
import sys
from pickle_structure import inspect_artifact

for line in sys.stdin:
    row = json.loads(line)
    if not re.fullmatch(r"BEN-PKL-\d{4}", row["id"]) or row["label"] != "benign":
        raise ValueError("Expected an unchanged source-labelled raw-pickle control")
    index = int(row["id"].rsplit("-", 1)[1]) - 1
    if not 0 <= index < 500 or index % 2 != 1:
        raise ValueError("Unexpected raw-control source identity")
    original = bytes.fromhex(row["bytes_hex"])
    # Construct trusted primitives from the generator's declared intent. Do not
    # load or repair the malformed original, and do not assign a malware label.
    sibling = pickle.dumps(collections.OrderedDict([(f"layer_{index:03d}", 5.0)]), protocol=2)
    print(json.dumps({"id": row["id"], "original_sha256": hashlib.sha256(original).hexdigest(),
                      "original_structure": inspect_artifact(original), "source_label": row["label"],
                      "sibling_id": row["id"] + "-valid-conformance", "sibling_hex": sibling.hex(),
                      "sibling_sha256": hashlib.sha256(sibling).hexdigest(), "sibling_structure": inspect_artifact(sibling),
                      "sibling_label": "TRUSTED_GENERATED_VALID_SERIALIZATION_NOT_MALWARE_GROUND_TRUTH"}), flush=True)
