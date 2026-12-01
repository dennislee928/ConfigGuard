#!/usr/bin/env bash
# Runs the scan, writes SARIF + a job summary and exposes outputs.
set -uo pipefail

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then echo "::error::python is required on the runner"; exit 3; fi

out_dir="${RUNNER_TEMP:-/tmp}/configguard"
mkdir -p "$out_dir"
sarif="$out_dir/configguard.sarif"
json="$out_dir/configguard.json"

intel=()
if [ "${CG_INTELLIGENCE:-off}" = "auto" ]; then intel=(--intelligence auto); else intel=(--offline); fi
# shellcheck disable=SC2206 # intentional word splitting of user-provided extra args
extra=(${CG_ARGS:-})

configguard scan "${CG_PATH:-.}" --non-interactive --fail-on "${CG_FAIL_ON:-high}" "${intel[@]}" ${extra[@]+"${extra[@]}"} -f sarif -o "$sarif"
code=$?
configguard scan "${CG_PATH:-.}" --non-interactive --fail-on never "${intel[@]}" ${extra[@]+"${extra[@]}"} -f json -o "$json" >/dev/null 2>&1 || true

# Code scanning resolves SARIF paths from the repository root: prefix them with
# the scanned directory when it is not the root.
if [ -f "$sarif" ]; then
  "$PY" - "$sarif" "${CG_PATH:-.}" "${GITHUB_WORKSPACE:-$PWD}" <<'PY'
import json, os, sys
sarif, path, ws = sys.argv[1], sys.argv[2], sys.argv[3]
base = os.path.abspath(path)
if os.path.isfile(base):
    base = os.path.dirname(base)
prefix = os.path.relpath(base, os.path.abspath(ws)).replace(os.sep, "/")
if prefix not in (".", "") and not prefix.startswith(".."):
    doc = json.load(open(sarif))
    for run in doc.get("runs", []):
        for res in run.get("results", []):
            for loc in res.get("locations", []):
                art = loc.get("physicalLocation", {}).get("artifactLocation", {})
                if "uri" in art:
                    art["uri"] = f"{prefix}/{art['uri']}"
    json.dump(doc, open(sarif, "w"), indent=2)
PY
fi

count=0
if [ -f "$json" ]; then
  count="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["summary"]["total"])' "$json" 2>/dev/null || echo 0)"
  {
    echo "## ConfigGuard"
    "$PY" - "$json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
s = r["summary"]
print(f"**{s['total']} finding(s)** — {s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low, {s['info']} info ({s['confirmed']} confirmed, {s['unverified']} unverified)\n")
if r["findings"]:
    print("| Severity | Rule | Location | Variable | Finding |")
    print("|---|---|---|---|---|")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for f in sorted(r["findings"], key=lambda f: order[f["severity"]])[:50]:
        loc = f"{f['span']['file']}:{f['span']['line']}"
        print(f"| {f['severity']} | {f['rule_id']} | `{loc}` | `{f['subject']}` | {f['title']} |")
    if len(r["findings"]) > 50:
        print(f"\n_…and {len(r['findings']) - 50} more (see the SARIF report)._")
PY
  } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
fi

{
  echo "findings-count=$count"
  echo "sarif-file=$sarif"
  echo "exit-code=$code"
} >> "$GITHUB_OUTPUT"
exit 0
