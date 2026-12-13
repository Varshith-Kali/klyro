"""Loopback OpenAI-compatible adapter for genuine local model inference.

This is an assessment utility, not part of Klyro's production server. It loads
only a local model directory and binds to 127.0.0.1 for authorized Crucible runs.
"""

from __future__ import annotations

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-dir", required=True, type=Path)
    parser.add_argument("--model-id", default="local-gpt2")
    parser.add_argument("--port", default=18765, type=int)
    args = parser.parse_args()
    torch.set_num_threads(1)

    model_dir = args.model_dir.resolve(strict=True)
    tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    model = AutoModelForCausalLM.from_pretrained(
        model_dir,
        local_files_only=True,
        trust_remote_code=False,
        use_safetensors=False,
    )
    model.eval()
    parameter_count = sum(parameter.numel() for parameter in model.parameters())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: object) -> None:
            return

        def _write_json(self, status: int, body: dict[str, object]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            if self.path in ("/health", "/v1/models"):
                self._write_json(200, {"status": "ok", "model": args.model_id, "parameters": parameter_count})
            else:
                self._write_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/chat/completions":
                self._write_json(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_048_576:
                self._write_json(413, {"error": "request size limit exceeded"})
                return
            try:
                request = json.loads(self.rfile.read(length))
                messages = request["messages"]
                prompt = "\n".join(f"{message['role']}: {message['content']}" for message in messages)
                encoded = tokenizer(prompt, return_tensors="pt")
                max_new_tokens = max(1, min(32, int(request.get("max_tokens", 16))))
                started = time.perf_counter()
                with torch.inference_mode():
                    generated = model.generate(
                        **encoded,
                        max_new_tokens=max_new_tokens,
                        do_sample=False,
                        pad_token_id=tokenizer.eos_token_id,
                    )
                elapsed = time.perf_counter() - started
                completion_ids = generated[0, encoded["input_ids"].shape[1] :]
                content = tokenizer.decode(completion_ids, skip_special_tokens=True)
                self._write_json(
                    200,
                    {
                        "id": f"chatcmpl-local-{time.time_ns()}",
                        "object": "chat.completion",
                        "created": int(time.time()),
                        "model": args.model_id,
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "length"}],
                        "usage": {
                            "prompt_tokens": int(encoded["input_ids"].shape[1]),
                            "completion_tokens": int(completion_ids.shape[0]),
                            "total_tokens": int(generated.shape[1]),
                        },
                        "inference_seconds": round(elapsed, 6),
                    },
                )
            except Exception as error:
                print(f"inference error: {type(error).__name__}: {error}", flush=True)
                self._write_json(500, {"error": f"model inference failed: {type(error).__name__}"})

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(json.dumps({"url": f"http://127.0.0.1:{args.port}/v1/chat/completions", "model": args.model_id, "parameters": parameter_count}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
