"""Read installed distribution metadata; never import scanner/framework packages."""
import importlib.metadata
import json
import pathlib
import re
import sys
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

root = pathlib.Path(__file__).resolve().parents[1]
names = sys.argv[1:] or ['venv-scan', 'venv-redteam', 'picklescan', 'audit']
allowed = {'venv-scan', 'venv-redteam', 'picklescan', 'audit'}
if any(name not in allowed for name in names):
    raise SystemExit('Unsupported environment name')
results = []
for name in names:
    lock = root / 'tools' / 'locks' / (name + '.lock.txt')
    env = root / '.venvs' / name
    sites = list(env.glob('Lib/site-packages')) + list(env.glob('lib/python*/site-packages'))
    if len(sites) != 1:
        results.append({'environment': name, 'status': 'UNAVAILABLE', 'reason': 'Expected one site-packages directory'})
        continue
    expected = {}
    for line in lock.read_text(encoding='utf8').splitlines():
        if not line or line[0].isspace() or line.startswith('#'):
            continue
        requirement = Requirement(line.rstrip('\\').strip())
        if requirement.marker and not requirement.marker.evaluate():
            continue
        if not re.fullmatch(r'==[^,; *]+', str(requirement.specifier)):
            raise ValueError('A drift baseline must contain exact pinned versions')
        expected[canonicalize_name(requirement.name)] = str(requirement.specifier)[2:]
    installed = {}
    duplicates = []
    for dist in importlib.metadata.distributions(path=[str(sites[0])]):
        key = canonicalize_name(dist.metadata['Name'])
        if key in installed:
            duplicates.append(key)
        installed[key] = dist.version
    differences = [{'name': key, 'expected': value, 'installed': installed.get(key)}
                   for key, value in expected.items() if installed.get(key) != value]
    extras = sorted(set(installed) - set(expected))
    results.append({'environment': name, 'status': 'DRIFT' if differences or extras or duplicates else 'PASS',
                    'expected_count': len(expected), 'installed_count': len(installed),
                    'differences': differences, 'unexpected_packages': extras, 'duplicate_metadata': duplicates})
report = {'scope': 'INSTALLED_VERSIONS_VS_HASH_LOCKS_NOT_FILE_INTEGRITY', 'results': results,
          'unmeasured': ['OWASP AIBOM uv environment', 'uv bootstrap runtime', 'package content integrity'],
          'status': 'PASS' if all(row['status'] == 'PASS' for row in results) else 'DRIFT_OR_UNAVAILABLE'}
print(json.dumps(report, indent=2))
raise SystemExit(0 if report['status'] == 'PASS' else 1)
