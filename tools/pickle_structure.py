"""Independent CPython static-disassembly oracle. Never unpickle or extract paths."""
import hashlib
import io
import pickletools
import zipfile

BYTE_LIMIT = 32 * 1024 * 1024


class LimitExceeded(Exception):
    pass


class BoundedSink:
    def __init__(self):
        self.size = 0

    def write(self, text):
        self.size += len(text)
        if self.size > 8 * 1024 * 1024:
            raise LimitExceeded("Static disassembly output bound exceeded")


def inspect_raw(raw, required_streams=None):
    if len(raw) > BYTE_LIMIT:
        return {"status": "INCOMPLETE", "reason": "Static byte bound exceeded"}
    stream, count, streams = io.BytesIO(raw), 0, 0
    try:
        if not raw:
            raise ValueError("Empty pickle input")
        while stream.tell() < len(raw):
            start = stream.tell()
            for _, _, _ in pickletools.genops(stream):
                count += 1
                if count > 200000:
                    raise LimitExceeded("Static opcode bound exceeded")
            stream.seek(start)
            pickletools.dis(stream, out=BoundedSink(), memo={})
            streams += 1
            if required_streams and streams == required_streams:
                return {"status": "VALID_LEGACY_METADATA", "streams": streams, "opcodes": count, "metadata_bytes": stream.tell(), "opaque_tensor_bytes": len(raw) - stream.tell()}
        if required_streams:
            raise ValueError("Missing legacy PyTorch metadata stream")
        return {"status": "VALID_STATIC_DISASSEMBLY", "streams": streams, "opcodes": count}
    except (LimitExceeded, MemoryError, RecursionError) as error:
        return {"status": "INCOMPLETE", "reason": type(error).__name__ + ": " + str(error)}
    except (ValueError, UnicodeError, OverflowError) as error:
        return {"status": "INVALID_STATIC_DISASSEMBLY", "reason": type(error).__name__ + ": " + str(error)}


def inspect_artifact(raw):
    if len(raw) > BYTE_LIMIT:
        return {"status": "INCOMPLETE", "reason": "Static byte bound exceeded", "members": []}
    if not raw.startswith(b"PK"):
        # Legacy torch.save has five independent metadata pickles, then raw
        # storage records. Match literal magic/protocol streams without loading.
        stream = io.BytesIO(raw)
        try:
            literals = []
            for _ in range(2):
                operations = []
                for operation in pickletools.genops(stream):
                    operations.append(operation)
                    if len(operations) > 3:
                        break
                values = [arg for opcode, arg, _ in operations if opcode.name not in ("PROTO", "STOP")]
                if not operations or len(operations)>3 or operations[-1][0].name!="STOP" or len(values) != 1 or not isinstance(values[0], int) or any(op.name not in ("PROTO", "STOP", "INT", "LONG", "LONG1", "LONG4", "BININT", "BININT1", "BININT2") for op, _, _ in operations):
                    break
                literals.append(values[0])
            if literals == [0x1950A86A20F9469CFC6C, 1001]:
                return {**inspect_raw(raw, required_streams=5), "members": []}
        except (ValueError, UnicodeError, OverflowError):
            pass
        return {**inspect_raw(raw), "members": []}
    members = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > 1024:
                raise LimitExceeded("Archive member-count bound exceeded")
            total = 0
            for entry in entries:
                if not entry.filename.lower().endswith((".pkl", ".pickle")):
                    continue
                total += entry.file_size
                if total > BYTE_LIMIT or entry.flag_bits & 1:
                    raise LimitExceeded("Archive pickle byte bound or encryption restriction")
                with archive.open(entry) as source:
                    payload = source.read(BYTE_LIMIT + 1)
                members.append({"path": entry.filename, "sha256": hashlib.sha256(payload).hexdigest(), **inspect_raw(payload)})
        status = "INCOMPLETE" if not members or any(m["status"] == "INCOMPLETE" for m in members) else "INVALID_STATIC_DISASSEMBLY" if any(m["status"] == "INVALID_STATIC_DISASSEMBLY" for m in members) else "VALID_STATIC_DISASSEMBLY"
        return {"status": status, "members": members}
    except LimitExceeded as error:
        return {"status": "INCOMPLETE", "reason": str(error), "members": members}
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, ValueError) as error:
        return {"status": "INVALID_STATIC_DISASSEMBLY", "reason": type(error).__name__ + ": " + str(error), "members": members}


if __name__ == "__main__":
    import json
    import sys
    for line in sys.stdin:
        row = json.loads(line)
        raw = bytes.fromhex(row["bytes_hex"])
        print(json.dumps({"id": row["id"], "sha256": hashlib.sha256(raw).hexdigest(), **inspect_artifact(raw)}), flush=True)
