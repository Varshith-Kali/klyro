import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

root = Path(__file__).resolve().parent.parent
default_run = root / "evidence" / "runs" / "20261213T0141"
bom_path = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else default_run / "platform-cdxgen-ai.cdx.json"
run = bom_path.parent
bom = json.loads(bom_path.read_text(encoding="utf-8"))
queries = []
for component in bom.get("components", []):
    if component.get("type") != "library" or not component.get("name") or not component.get("version"):
        continue
    purl = component.get("purl", "")
    if purl.startswith("pkg:npm/"):
        # CycloneDX permits a scoped npm package to be represented as
        # group="@scope", name="package". Query OSV with the canonical npm
        # package name reconstructed from the PURL; querying only `name`
        # would silently turn @types/body-parser into the unrelated package
        # body-parser and produce false vulnerability matches.
        # The first @ after the package path separates its version. Scoped
        # names start with @ and therefore use the final @ as the separator.
        raw = unquote(purl.removeprefix("pkg:npm/").split("#", 1)[0].split("?", 1)[0])
        version_sep = raw.rfind("@")
        package_name = raw[:version_sep] if version_sep > 0 else raw
        if not package_name:
            package_name = component["name"]
        ecosystem = "npm"
    else:
        # Only query the package ecosystem when the BOM gives an explicit
        # ecosystem-qualified PURL. Guessing from a display name is unsafe.
        continue
    queries.append(
        {
            "package": {"name": package_name, "ecosystem": ecosystem},
            "version": component["version"],
        }
    )

endpoint = "https://api.osv.dev/v1/querybatch"
payload = json.dumps({"queries": queries}).encode("utf-8")
request = Request(
    endpoint,
    data=payload,
    headers={"Content-Type": "application/json", "User-Agent": "platform-real-project-osv-audit/1.0"},
    method="POST",
)
started = time.monotonic()
with urlopen(request, timeout=90) as response:
    status = response.status
    result = json.loads(response.read().decode("utf-8"))
completed = datetime.now(timezone.utc).isoformat()
results = result.get("results", [])
records = []
for query, item in zip(queries, results):
    vulns = item.get("vulns", [])
    if vulns:
        records.append(
            {
                "package": query["package"],
                "version": query["version"],
                "vulnerabilities": [
                    {"id": vuln.get("id"), "modified": vuln.get("modified"), "summary": vuln.get("summary", "")}
                    for vuln in vulns
                ],
            }
        )
report = {
    "evidence_class": "REAL_TOOL + REAL_PROJECT",
    "source": endpoint,
    "queried_at_utc": completed,
    "cache_max_age_seconds": 0,
    "http_status": status,
    "project_bom_sha256": __import__("hashlib").sha256(bom_path.read_bytes()).hexdigest(),
    "query_count": len(queries),
    "response_count": len(results),
    "packages_with_vulnerabilities": len(records),
    "vulnerability_records": records,
    "elapsed_seconds": round(time.monotonic() - started, 3),
}
out = run / "osv-live-platform.json"
out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(json.dumps({k: report[k] for k in ("source", "queried_at_utc", "http_status", "query_count", "response_count", "packages_with_vulnerabilities", "elapsed_seconds", "project_bom_sha256")}))
print("OUTPUT", out)
raise SystemExit(0 if status == 200 and len(results) == len(queries) else 1)
