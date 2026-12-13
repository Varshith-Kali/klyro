import json
import sys
from importlib.metadata import version
from pathlib import Path

import cyclonedx
from jsonschema import validators
from referencing import Registry, Resource

root = Path(__file__).resolve().parent.parent
run = root / "evidence" / "runs" / "20261213T0141"
schema_dir = Path(cyclonedx.__file__).parent / "schema" / "_res"
schemas = {
    "http://cyclonedx.org/schema/bom-1.6.schema.json": json.loads(
        (schema_dir / "bom-1.6.SNAPSHOT.schema.json").read_text(encoding="utf-8")
    ),
    "http://cyclonedx.org/schema/jsf-0.82.SNAPSHOT.schema.json": json.loads(
        (schema_dir / "jsf-0.82.SNAPSHOT.schema.json").read_text(encoding="utf-8")
    ),
    "http://cyclonedx.org/schema/spdx.SNAPSHOT.schema.json": json.loads(
        (schema_dir / "spdx.SNAPSHOT.schema.json").read_text(encoding="utf-8")
    ),
}
registry = Registry().with_resources(
    (uri, Resource.from_contents(schema)) for uri, schema in schemas.items()
)
validator_class = validators.validator_for(schemas["http://cyclonedx.org/schema/bom-1.6.schema.json"])
validator = validator_class(schemas["http://cyclonedx.org/schema/bom-1.6.schema.json"], registry=registry)
print("JSONSCHEMA_VERSION", version("jsonschema"))
print("SCHEMA", "CycloneDX 1.6", "SOURCE", schema_dir / "bom-1.6.SNAPSHOT.schema.json")
failed = False
paths = [
    Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else run / "platform-cdxgen-ai.cdx.json",
    Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else run / "platform-inhouse-project-ai.cdx.json",
    run / "owasp-aibom-tiny-gpt2.json",
]
for path in paths:
    file_name = path.name
    bom = json.loads(path.read_text(encoding="utf-8"))
    errors = sorted(validator.iter_errors(bom), key=lambda error: list(map(str, error.absolute_path)))
    print(
        "BOM",
        file_name,
        "FORMAT",
        bom.get("bomFormat"),
        "SPEC",
        bom.get("specVersion"),
        "COMPONENTS",
        len(bom.get("components", [])),
        "DEPENDENCIES",
        len(bom.get("dependencies", [])),
        "ROOT",
        bom.get("metadata", {}).get("component", {}).get("name"),
        "VALID",
        not errors,
    )
    for error in errors[:20]:
        print("SCHEMA_ERROR", "/".join(map(str, error.absolute_path)), error.message)
    failed = failed or bool(errors)
raise SystemExit(1 if failed else 0)
