"""Trusted primitive construction + CPython static disassembly; never unpickle.

This is a serialization conformance oracle, not a real-model malware labeler.
"""
import hashlib
import io
import json
import pickle
import pickletools

rows = []
for protocol in range(6):
    for variant in range(24):
        value = {"index": variant, "data": [None, True, variant, "example", b"cos\nsystem\n(S'DATA_ONLY'\ntR.", "(" * 80]}
        raw = pickle.dumps(value, protocol=protocol)
        pickletools.dis(raw, out=io.StringIO())
        rows.append({"id": f"primitive-{protocol}-{variant}", "protocol": protocol, "expected": "no_security_signal",
                     "oracle": "CPYTHON_DUMPS_TRUSTED_PRIMITIVES_AND_PICKLETOOLS_DIS", "sha256": hashlib.sha256(raw).hexdigest(), "bytes_hex": raw.hex()})
print(json.dumps({"scope": "GENERATED_PRIMITIVE_SERIALIZATION_CONFORMANCE_NOT_MALWARE_ACCURACY", "objects_loaded": False, "rows": rows}))
