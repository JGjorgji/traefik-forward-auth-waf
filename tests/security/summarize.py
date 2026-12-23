"""Turn retained evidence into a concise local report; fail if evidence is incomplete."""
import json
from pathlib import Path
import sys

root = Path("/results")
rows = []
failures = []
for phase in ["main", "isolation", "outage", "recovery"]:
    report = json.loads((root / f"{phase}.json").read_text())
    rows.append(f"| {phase} | {report['passed']} | {report['failed']} |")
    failures.extend(x for x in report["results"] if not x["pass"])
unit = [json.loads(line) for line in (root / "unit.json").read_text().splitlines()]
if not any(x.get("Action") in {"pass", "fail"} and "Test" not in x for x in unit):
    raise RuntimeError("Go test evidence is incomplete")
unit_fail = [x["Test"] for x in unit if x.get("Action") == "fail" and "/" not in x.get("Test", "") and x.get("Test")]
unit_pass = [x["Test"] for x in unit if x.get("Action") == "pass" and "/" not in x.get("Test", "") and x.get("Test")]
rows.append(f"| Go top-level tests (includes existing tests) | {len(unit_pass)} | {len(unit_fail)} |")
fuzz = (root / "fuzz.log").read_text()
text = "# Security lab evidence\n\n" + "| Phase | Passed | Failed |\n| --- | ---: | ---: |\n" + "\n".join(rows)
text += "\n\nFailures are retained as failing contracts. A clean ordinary Go test suite does not clear these findings.\n"
text += "\n## HTTP failures\n\n"
for failure in failures:
    seen = failure.get("observed", {})
    text += f"- {failure['name']}: status {seen.get('status', '?')}; {len(seen.get('receipts', []))} backend receipt(s).\n"
text += "\n## Go contract failures\n\n" + "\n".join(f"- {name}" for name in unit_fail) + "\n"
text += "\n## Bounded parser fuzzing\n\n```text\n" + fuzz.strip() + "\n```\n"
text += "\nScope: synthetic HTTP/1.1 policy fixtures through the pinned Traefik image, direct handler/parser contracts, and network/outage controls. This is not a complete homelab audit.\n"
(root / "summary.md").write_text(text)
print(text)
sys.exit(0)
