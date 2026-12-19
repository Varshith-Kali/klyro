const checks = [
  {
    id: "lodash-4.17.20-vulnerable",
    version: "4.17.20",
    expected_advisories: ["GHSA-29mw-wpgm-hmr9"],
    expected_vulnerable: true,
  },
  {
    id: "lodash-4.17.21-fixed-for-selected-advisory",
    version: "4.17.21",
    expected_advisories: ["GHSA-29mw-wpgm-hmr9"],
    expected_vulnerable: false,
  },
  {id:"torch-cpu-2.11.0-vulnerable",package:{name:"torch",ecosystem:"PyPI"},version:"2.11.0+cpu",expected_advisories:["GHSA-rrmf-rvhw-rf47"],expected_vulnerable:true},
  {id:"torch-cpu-2.16.0-fixed-for-selected-advisory",package:{name:"torch",ecosystem:"PyPI"},version:"2.16.0+cpu",expected_advisories:["GHSA-rrmf-rvhw-rf47"],expected_vulnerable:false},
];
const response = await fetch("https://api.osv.dev/v1/querybatch", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "User-Agent": "platform-osv-positive-control/1.0",
  },
  body: JSON.stringify({ queries: checks.map((check) => ({
    package: check.package||{ name: "lodash", ecosystem: "npm" },
    version:check.version,
  })) }),
  signal: AbortSignal.timeout(20_000),
});
if (!response.ok) throw new Error(`Live OSV querybatch failed: HTTP ${response.status}`);
const payload = await response.json();
if (!Array.isArray(payload.results) || payload.results.length !== checks.length) {
  throw new Error("Live OSV returned a mismatched result count.");
}
const results = checks.map((check, index) => {
  const advisories = Array.isArray(payload.results[index]?.vulns) ? payload.results[index].vulns : [];
  const advisoryIds = advisories.map((item) => item.id);
  const matchedAdvisories = advisoryIds.filter((id) => check.expected_advisories.includes(id));
  const vulnerable = matchedAdvisories.length > 0;
  return { ...check, observed_vulnerable: vulnerable, matched_advisory_ids: matchedAdvisories, all_advisory_ids: advisoryIds };
});
const passed = results.every((result) => result.expected_vulnerable === result.observed_vulnerable);
console.log(JSON.stringify({
  evidence_class: "REAL_TOOL",
  service: "OSV querybatch live API",
  checked_at: new Date().toISOString(),
  cache_status: "not_cached",
  note: "Control checks the selected advisory's affected-version range; unrelated advisories are reported but do not fail the fixed-version control.",
  results,
  passed,
}, null, 2));
if (!passed) process.exitCode = 1;
