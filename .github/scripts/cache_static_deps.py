#!/usr/bin/env python3
"""Download and verify static dependency tarballs defined in cmake/static-deps.json."""

import argparse
import hashlib
import json
import os
import sys
import urllib.request


def verify_hash(path: str, algo: str, expected: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest()
    if actual.lower() != expected.lower():
        raise ValueError(f"{algo} mismatch for {path}: got {actual}, expected {expected}")
    return actual


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps-json", default="cmake/static-deps.json")
    parser.add_argument("--out-dir", default=".static-deps-mirror")
    args = parser.parse_args()

    with open(args.deps_json, encoding="utf-8") as fh:
        deps = json.load(fh)

    os.makedirs(args.out_dir, exist_ok=True)

    for _name, spec in sorted(deps.items()):
        version = spec["version"]
        source = spec["source"].replace("${version}", version)
        mirrors = [m.replace("${version}", version) for m in spec["mirrors"]]
        algo, expected = spec["hash"].split("=", 1)
        algo = algo.lower()
        dest = os.path.join(args.out_dir, source)

        downloaded = False
        for mirror in mirrors:
            url = f"{mirror.rstrip('/')}/{source}"
            print(f"Downloading {url} -> {dest}")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "llarp-ci/1.0"})
                with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
                    out.write(resp.read())
                actual = verify_hash(dest, algo, expected)
                print(f"Verified {source} ({algo}={actual[:16]}...)")
                downloaded = True
                break
            except Exception as exc:
                print(f"Mirror failed ({url}): {exc}", file=sys.stderr)
                if os.path.exists(dest):
                    os.remove(dest)
        if not downloaded:
            print(f"Failed to download and verify {source} from all mirrors", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
