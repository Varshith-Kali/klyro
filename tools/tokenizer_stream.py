"""Bounded original Hugging Face tokenizer traversal; upstream ModelAudit owns detection."""
from __future__ import annotations
import io
import math
from decimal import Decimal
import ijson
from modelaudit.utils.tokenizer import _token, _check_count, _merge_text, _unigram_piece


def validate_tokenizer_document(source: bytes) -> str:
    frames = []
    fields = events = 0
    model_found = False
    vocab_kind = None
    for prefix, event, value in ijson.parse(io.BytesIO(source)):
        events += 1
        if events > 8_000_000:
            raise ValueError("Tokenizer structural event bound exceeded")
        if prefix in ("model.merges", "added_tokens") and event not in ("start_array", "end_array", "map_key"):
            raise ValueError("Expected tokenizer merges/added_tokens array")
        if event in ("start_map", "start_array"):
            if not frames and event != "start_map":
                raise ValueError("Expected tokenizer object")
            frames.append(set() if event == "start_map" else None)
            if len(frames) > 128:
                raise ValueError("Tokenizer nesting exceeds bound")
            if prefix == "model" and event == "start_map":
                model_found = True
            if prefix == "model.vocab":
                vocab_kind = event
        elif event in ("end_map", "end_array"):
            frames.pop()
        elif event == "map_key":
            fields += 1
            if fields > 2_000_000 or len(value) > 4096:
                raise ValueError("Tokenizer key bound exceeded")
            if prefix in ("", "model") and "." in value:
                raise ValueError("Ambiguous tokenizer schema path")
            if value in frames[-1]:
                raise ValueError("Duplicate JSON tokenizer key")
            frames[-1].add(value)
        elif event == "string" and len(value.encode("utf-8")) > 1_048_576:
            raise ValueError("Tokenizer string exceeds bound")
    if frames or not model_found or vocab_kind not in ("start_map", "start_array"):
        raise ValueError("Missing tokenizer model.vocab schema")
    return vocab_kind


def visit_tokenizer_fields(source: bytes, visit, vocab_kind: str) -> None:
    count = 0
    if vocab_kind == "start_map":
        for token, rank in ijson.kvitems(io.BytesIO(source), "model.vocab"):
            count += 1
            _check_count(count)
            if type(rank) is not int or rank < 0 or rank > 2**53-1:
                raise ValueError("Invalid tokenizer token ID")
            visit(_token(token), "vocab")
    else:
        for item in ijson.items(io.BytesIO(source), "model.vocab.item"):
            count += 1
            _check_count(count)
            if isinstance(item, list) and len(item) == 2:
                if type(item[1]) not in (int, float, Decimal):
                    raise ValueError("Invalid unigram score type")
                item = [item[0], float(item[1])]
                if not math.isfinite(item[1]):
                    raise ValueError("Invalid unigram score")
            visit(_unigram_piece(item), "vocab")
    prefix = next(ijson.items(io.BytesIO(source), "model.continuing_subword_prefix"), "") or ""
    prefix = _token(prefix)
    for section, location in (("added_tokens", "added_tokens.item"), ("merges", "model.merges.item")):
        count_section = 0
        for item in ijson.items(io.BytesIO(source), location):
            count_section += 1
            _check_count(count_section)
            visit(_token(item.get("content") if isinstance(item, dict) else item) if section == "added_tokens" else _merge_text(item, prefix), section)
        count += count_section
    if not count:
        raise ValueError("Empty tokenizer vocabulary")
