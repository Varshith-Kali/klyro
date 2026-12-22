"""Run the pinned upstream OWASP metadata extractor on an already-read snapshot.

No remote re-resolution, model loading or inference. The wrapper replaces only
the input acquisition methods, retaining upstream extraction and serialization.
"""
import importlib.metadata
import json
import pathlib
import platform
import re
import sys
from types import SimpleNamespace


def deny_remote_operations(event, _args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "subprocess.Popen", "os.system"}:
        raise RuntimeError("Snapshot adapter prohibits network and subprocess operations")


# Windows platform discovery may run the fixed standard-library version probe.
# Cache it before the untrusted snapshot is read and block later processes.
platform.platform()
platform.uname().processor
sys.addaudithook(deny_remote_operations)
checkout, snapshot_path, output_path = map(pathlib.Path, sys.argv[1:4])
sys.path.insert(0, str(checkout.resolve()))
from huggingface_hub import ModelCard
from src.models.extractor import EnhancedExtractor
from src.models.service import AIBOMService

snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
repo = snapshot["repo_id"]
revision = snapshot["revision"]
if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[a-f\d]{40}", revision):
    raise ValueError("A full pinned model repository identity is required")
if importlib.metadata.version("owasp-aibom-generator") != "1.0.2":
    raise RuntimeError("Unexpected upstream OWASP AIBOM version")

artifacts = snapshot["artifacts"]
readme = artifacts.get("README.md")
card = ModelCard(readme) if readme else None
info = SimpleNamespace(
    modelId=repo,
    sha=revision,
    pipeline_tag=snapshot.get("pipeline_tag"),
    card_data=card.data if card else None,
    siblings=[SimpleNamespace(rfilename=f["path"], size=f["size_bytes"]) for f in snapshot["files"]],
)


class SnapshotApi:
    def model_info(self, model_id, **_kwargs):
        if model_id != repo:
            raise ValueError("Unexpected model identity")
        return info


class SnapshotExtractor(EnhancedExtractor):
    def _download_and_parse_config(self, model_id, filename):
        if model_id != repo or filename not in {"config.json", "tokenizer_config.json"}:
            return None
        try:
            data = json.loads(artifacts.get(filename, "null"))
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    def _get_readme_content(self, _model_card, _model_id):
        return readme

    def _detect_license_from_file(self, _model_id):
        # No second download. Model-card license extraction remains upstream.
        return None


class SnapshotService(AIBOMService):
    def _fetch_model_info(self, model_id):
        return SnapshotApi().model_info(model_id)

    def _fetch_model_card(self, model_id):
        if model_id != repo:
            raise ValueError("Unexpected model identity")
        return card

    def _extract_metadata(self, model_id, model_info, model_card, enable_summarization=False):
        extractor = SnapshotExtractor(SnapshotApi(), model_file_extractors=[])
        if self.registry_manager:
            extractor.registry_manager = self.registry_manager
            extractor.registry_fields = self.registry_manager.get_field_definitions()
        metadata = extractor.extract_metadata(model_id, model_info, model_card, enable_summarization=False)
        self.extraction_results = extractor.extraction_results
        return metadata


service = SnapshotService(use_inference=False, model_file_extractors=[])
bom = service.generate_aibom(repo, include_inference=False, enable_summarization=False)
report = service.get_enhancement_report()
component = next((c for c in bom.get("components", []) if c.get("type") == "machine-learning-model"), None)
if not report or not component or component.get("version") != revision[:8] or component.get("name") != repo.split("/")[-1]:
    raise RuntimeError("Upstream output lacks the expected model identity or generation report")
output_path.write_text(json.dumps({"bom": bom, "schema_validation": report.get("schema_validation"),
                                  "version": importlib.metadata.version("owasp-aibom-generator")}, ensure_ascii=False), encoding="utf-8")
