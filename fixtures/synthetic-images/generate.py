#!/usr/bin/env python3
"""Generate synthetic OCI image build contexts with randomized credential mechanisms.

Each context is written to fixtures/synthetic-images/<set>/<name>/ with:
  Dockerfile, entrypoint.sh, expected-contract.json

The 'holdout' set uses a disjoint seed space and vocabulary mix and must never
be used while developing or tuning inference rules.
"""
import argparse
import json
import random
from pathlib import Path

PREFIXES = ["APP", "SVC", "NODE", "CORE", "ZEPHYR", "ORBIT", "LUMEN", "KESTREL", "VANTA", "QUILL"]
SUFFIX_PW = ["PASSWORD", "PASS", "PASSWD", "SECRET", "AUTH_KEY", "ACCESS_KEY"]
SUFFIX_USER = ["USER", "USERNAME", "LOGIN", "ADMIN_USER"]
WEAK = ["changeme", "admin", "password", "secret", "default", "123456", ""]
BIN = ["server", "daemon", "svc", "engine"]


def contract(name, binds, claims):
    return {"subject": f"cg-synth/{name}:test", "credentials": binds, "claims": claims}


MECHANISMS = ["fallback", "dockerfile_env", "required", "file_secret", "auth_toggle", "unused"]


def make_case(rng: random.Random, name: str, index: int):
    prefix = rng.choice(PREFIXES) + ("_" + rng.choice(PREFIXES) if rng.random() < 0.3 else "")
    pw = f"{prefix}_{rng.choice(SUFFIX_PW)}"
    user = f"{prefix}_{rng.choice(SUFFIX_USER)}"
    binary = rng.choice(BIN)
    mechanism = MECHANISMS[index % len(MECHANISMS)]
    weak = rng.choice(WEAK[:-1])
    dockerfile = ["FROM alpine:3.20", "COPY entrypoint.sh /usr/local/bin/entrypoint.sh",
                  "RUN chmod +x /usr/local/bin/entrypoint.sh"]
    sh = ["#!/bin/sh", "set -eu"]
    binds, claims = [], []

    if mechanism == "fallback":
        sh.append(f'PASS="${{{pw}:-{weak}}}"')
        sh.append(f'exec /usr/bin/{binary} --user "${{{user}:-root}}" --password-stdin <<EOF\n$PASS\nEOF')
        binds.append({"variable": pw, "kind": "password", "default": weak})
        binds.append({"variable": user, "kind": "username", "default": "root"})
        claims += [{"predicate": "has_unsafe_fallback", "variable": pw},
                   {"predicate": "consumes_environment_variable", "variable": pw},
                   {"predicate": "has_default_credential", "variable": pw}]
    elif mechanism == "dockerfile_env":
        dockerfile.insert(1, f"ENV {pw}={weak}")
        sh.append(f'exec /usr/bin/{binary} --auth "${pw}"')
        binds.append({"variable": pw, "kind": "password", "default": weak})
        claims += [{"predicate": "has_default_credential", "variable": pw},
                   {"predicate": "consumes_environment_variable", "variable": pw},
                   {"predicate": "leaks_credential_to_process_args", "variable": pw}]
    elif mechanism == "required":
        sh.append(f': "${{{pw}:?{pw} is required}}"')
        sh.append(f'export {pw}')
        sh.append(f'exec /usr/bin/{binary}')
        binds.append({"variable": pw, "kind": "password", "default": None})
        claims += [{"predicate": "consumes_environment_variable", "variable": pw}]
    elif mechanism == "file_secret":
        sh.append(f'if [ -n "${{{pw}_FILE:-}}" ]; then {pw}="$(cat "${pw}_FILE")"; fi')
        sh.append(f'export {pw}="${{{pw}:-}}"')
        sh.append(f'exec /usr/bin/{binary}')
        binds.append({"variable": pw, "kind": "password", "default": None, "file_variant": f"{pw}_FILE"})
        claims += [{"predicate": "supports_file_based_secret", "variable": pw},
                   {"predicate": "consumes_environment_variable", "variable": pw}]
    elif mechanism == "auth_toggle":
        toggle = f"{prefix}_AUTH_ENABLED"
        sh.append(f'if [ "${{{toggle}:-false}}" = "false" ]; then')
        sh.append(f'  exec /usr/bin/{binary} --no-auth')
        sh.append("fi")
        sh.append(f'exec /usr/bin/{binary} --password "${pw}"')
        binds.append({"variable": pw, "kind": "password", "default": None})
        claims += [{"predicate": "allows_anonymous_access", "variable": toggle, "default": "false"},
                   {"predicate": "consumes_environment_variable", "variable": pw},
                   {"predicate": "leaks_credential_to_process_args", "variable": pw}]
    else:  # unused: env declared in image but never consumed
        dockerfile.insert(1, f"ENV {pw}=")
        sh.append(f'exec /usr/bin/{binary}')
        binds.append({"variable": pw, "kind": "password", "default": ""})
        claims += [{"predicate": "consumes_environment_variable", "variable": pw, "negated": True}]

    dockerfile.append('ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]')
    return mechanism, "\n".join(dockerfile) + "\n", "\n".join(sh) + "\n", contract(name, binds, claims)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=["dev", "holdout"], default="dev")
    ap.add_argument("--count", type=int, default=12)
    ap.add_argument("--out", default=str(Path(__file__).parent))
    args = ap.parse_args()
    seed_base = 1_000 if args.set == "dev" else 9_000_000
    out = Path(args.out) / args.set
    for i in range(args.count):
        rng = random.Random(seed_base + i)
        name = f"{args.set}-{i:03d}"
        mechanism, dockerfile, sh, expected = make_case(rng, name, i)
        expected["mechanism"] = mechanism
        d = out / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "Dockerfile").write_text(dockerfile)
        (d / "entrypoint.sh").write_text(sh)
        (d / "expected-contract.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"generated {args.count} contexts in {out}")


if __name__ == "__main__":
    main()
