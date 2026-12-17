"""Original-file vocabulary adapter to the installed upstream ModelAudit detectors.

This is not a replacement scanner or a synthetic tokenizer.json projection.
Generic JAX/MXNet routing is inapplicable only after complete vocabulary-schema validation.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.metadata
import json
import os
import re
import sys
from pathlib import Path

from no_model_load_guard import install_no_model_load_guard

install_no_model_load_guard()
from modelaudit.scanners.tokenizer_privacy_scanner import TokenizerPrivacyAnalysis, TokenizerPrivacyScanner
from modelaudit.scanners.base import FORMAT_VALIDATION_CONFIG_KEY
from modelaudit.utils.tokenizer import _check_count, _token
from tokenizer_stream import validate_tokenizer_document, visit_tokenizer_fields
from ijson.common import JSONError


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON keys cannot be classified as a complete vocabulary")
    return result


def entries(path: Path, source: bytes):
    if path.name.lower() == "tiktoken.model":
        seen = set()
        lines = source.splitlines()
        _check_count(len(lines))
        for line in lines:
            parts = line.split()
            if len(parts) != 2 or not parts[1].isdigit():
                raise ValueError("Expected original tiktoken base64-token / rank rows")
            rank = int(parts[1])
            if rank in seen or rank > 2**53-1:
                raise ValueError("Invalid or duplicate tiktoken rank")
            seen.add(rank)
            decoded = base64.b64decode(parts[0], validate=True)
            if not decoded or len(decoded) > 4096:
                raise ValueError("Invalid tiktoken token length")
            try:
                text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                continue
            yield _token(text), "vocab"
        return
    obj = json.loads(source.decode("utf-8"), object_pairs_hook=unique_keys,
                     parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Nonfinite JSON constant")))
    if not isinstance(obj, dict) or not obj:
        raise ValueError("Expected a nonempty vocabulary object")
    if path.name.lower() == "vocab.json":
        _check_count(len(obj))
        for token, rank in obj.items():
            if type(rank) is not int or rank < 0 or rank > 2**53 - 1:
                raise ValueError("A standalone vocabulary must map every token to a nonnegative integer ID")
            yield _token(token), "vocab"
    elif path.name.lower() == "tekken.json":
        if set(obj) - {"config", "vocab", "special_tokens", "image"} or not isinstance(obj.get("config"), dict):
            raise ValueError("Unknown Tekken top-level fields; broader configuration inspection is required")
        image = obj.get("image")
        if image is not None and (not isinstance(image, dict) or set(image) - {"image_patch_size", "max_image_size", "spatial_merge_size"}
                                  or any(type(value) is not int or value < 1 or value > 2**31 - 1 for value in image.values())):
            raise ValueError("Unknown or invalid Tekken image metadata; configuration review required")
        vocab = obj.get("vocab")
        if not isinstance(vocab, list) or not vocab:
            raise ValueError("Missing Tekken vocabulary")
        _check_count(len(vocab))
        seen = set()
        for entry in vocab:
            if not isinstance(entry, dict) or set(entry) - {"rank", "token_bytes", "token_str"}:
                raise ValueError("Unknown Tekken token fields")
            rank = entry.get("rank")
            if type(rank) is not int or rank < 0 or rank in seen:
                raise ValueError("Invalid or duplicate Tekken rank")
            seen.add(rank)
            encoded = entry.get("token_bytes")
            if not isinstance(encoded, str):
                raise ValueError("Missing Tekken token bytes")
            decoded = base64.b64decode(encoded, validate=True)
            if len(decoded) > 4096:
                raise ValueError("Tekken token exceeds the upstream token-length bound")
            # UTF-8 byte fragments are valid tokens; invalid fragments are not invented text.
            try:
                text = decoded.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            if text is not None:
                yield _token(text), "vocab"
            display = entry.get("token_str")
            if display is not None:
                yield _token(display), "token_str"
        specials = obj.get("special_tokens", [])
        if not isinstance(specials, list) or len(specials) > 512000:
            raise ValueError("Invalid Tekken special tokens")
        for entry in specials:
            if not isinstance(entry, dict) or set(entry) - {"rank", "token_str", "is_control"}:
                raise ValueError("Unknown special-token fields")
            yield _token(entry.get("token_str")), "special_tokens"
    else:
        raise ValueError("Only original standalone vocab.json and tekken.json are eligible")


def inspect(path: Path):
    if not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
        raise ValueError("Vocabulary input exceeds the 64 MiB metadata cap")
    source = path.read_bytes()
    # Complete validation precedes declaring this detector profile applicable.
    upstream_tokenizer = path.name.lower() == "tokenizer.json"
    index = path.name.lower().endswith(".safetensors.index.json")
    plain_index = False
    if upstream_tokenizer:
        vocab_kind = validate_tokenizer_document(source)
        validated = []
    elif index:
        obj = json.loads(source.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=lambda value: (_ for _ in ()).throw(ValueError("Nonfinite JSON constant")))
        if not isinstance(obj, dict):
            raise ValueError("Expected metadata object")
        if index:
            weight_map = obj.get("weight_map")
            if not isinstance(weight_map, dict) or not weight_map or any(not isinstance(value, str) for value in weight_map.values()):
                raise ValueError("Expected a complete shard weight_map")
            metadata = obj.get("metadata", {})
            plain_index = not (set(obj) - {"metadata", "weight_map"}) and isinstance(metadata, dict) and len(metadata) <= 32
            plain_index = plain_index and all(isinstance(value, (str, int, float, bool)) and len(str(value)) <= 4096 and not any(marker in str(value) or marker in str(key) for marker in ("{{", "{%", "{#")) for key, value in metadata.items())
            plain_index = plain_index and all(re.fullmatch(r"[A-Za-z0-9_./+\-]{1,1024}", key) and re.fullmatch(r"[A-Za-z0-9_./+\-]+\.safetensors", value) and not value.startswith("/") and ".." not in value.split("/") for key, value in weight_map.items())
        elif not isinstance(obj.get("model"), dict) or not isinstance(obj["model"].get("vocab"), (dict, list)):
            raise ValueError("Expected a Hugging Face tokenizer model vocabulary")
        del obj
        validated = []
    else:
        validated = list(entries(path, source))
    config = {
        "max_file_read_size": 64 * 1024 * 1024,
        FORMAT_VALIDATION_CONFIG_KEY: {"path": os.path.abspath(path), "file_type_valid": True,
                                       "header_format": "validated_original_json_vocabulary", "extension_format": "json"},
    }
    if index:
        from modelaudit.scanners.manifest_scanner import ManifestScanner
        class PlainShardManifest(ManifestScanner):
            def _scan_embedded_jinja_templates(self, file_path, content, scan_result):
                # Only reached after whole-original-file validation of inert fields.
                # Tensor names/relative shard names cannot be executable templates.
                scan_result.add_check(name="Plain shard-index field scope", passed=True,
                                      message="All original fields validated as inert tensor/shard mappings; executable template fields absent",
                                      location=file_path)
        scanner = (PlainShardManifest if plain_index else ManifestScanner)(config=config)
        result = scanner.scan(str(path))
        result.metadata.update({"execution_profile": "ORIGINAL_PLAIN_INDEX_UPSTREAM_MANIFEST_SCANNER" if plain_index else "ORIGINAL_SHARD_INDEX_UPSTREAM_MANIFEST_SCANNER", "source_sha256": hashlib.sha256(source).hexdigest(), "modelaudit_version": importlib.metadata.version("modelaudit")})
        report = result.to_dict()
        report["errors"] = [] if result.success else [{"message": "Upstream shard manifest analysis incomplete"}]
        return report
    scanner = TokenizerPrivacyScanner(config=config)
    result = scanner._create_scan_result_after_preflight(str(path))
    if not result.success:
        raise ValueError("Upstream ModelAudit preflight failed")
    analysis = TokenizerPrivacyAnalysis(scanner)
    if upstream_tokenizer:
        visit_tokenizer_fields(source, analysis.inspect, vocab_kind)
    else:
        for token, section in validated:
            analysis.inspect(token, section)
    complete = analysis.report(result, str(path))
    result.bytes_scanned = len(source)
    result.metadata.update({"execution_profile": "ORIGINAL_VOCABULARY_NATIVE_MODELAUDIT_PRIVACY_ADAPTER",
                            "source_sha256": hashlib.sha256(source).hexdigest(),
                            "token_observations_examined": analysis.entries,
                            "modelaudit_version": importlib.metadata.version("modelaudit"),
                            "scope": "vocabulary privacy indicators; native Klyro validates configuration separately"})
    result.finish(success=complete and not result.has_errors)
    report = result.to_dict()
    report["errors"] = [] if result.success else [{"message": "Upstream vocabulary detector did not complete"}]
    return report


if __name__ == "__main__":
    try:
        report = inspect(Path(sys.argv[1]))
        print(json.dumps(report, ensure_ascii=True))
        raise SystemExit(2 if report["errors"] else 1 if report["has_warnings"] or report["has_errors"] else 0)
    except (ValueError, OSError, IndexError, JSONError) as error:
        print(json.dumps({"issues": [], "errors": [{"message": str(error)}]}))
        raise SystemExit(2)
