#!/usr/bin/env python3
"""Prune GHCR attestation referrer tags (sha256-*) and old unreferenced untagged versions."""

import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


REFERRER_TAG_RE = re.compile(r"^sha256-[0-9a-f]{64}(\.(att|sig|sbom))?$")
NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def github_request(url: str, token: str, method: str = "GET") -> tuple[bytes, dict[str, str]]:
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "llarp-ghcr-cleanup",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read(), dict(resp.headers.items())


def log(msg: str) -> None:
    print(msg, flush=True)


def list_package_versions(base_url: str, token: str) -> list[dict]:
    versions: list[dict] = []
    url: str | None = f"{base_url}?per_page=100"
    page_num = 1
    while url:
        log(f"Fetching package versions (page {page_num})...")
        body, headers = github_request(url, token)
        page = json.loads(body.decode("utf-8"))
        versions.extend(page)
        log(f"  page {page_num}: {len(page)} version(s) (total so far: {len(versions)})")
        link = headers.get("Link") or headers.get("link") or ""
        match = NEXT_LINK_RE.search(link)
        url = match.group(1) if match else None
        page_num += 1
    return versions


def get_ghcr_pull_token(owner: str, package: str, github_token: str) -> str:
    repo = f"{owner.lower()}/{package.lower()}"
    query = urllib.parse.urlencode({"scope": f"repository:{repo}:pull"})
    url = f"https://ghcr.io/token?{query}"
    basic = base64.b64encode(f"{owner}:{github_token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Basic {basic}",
            "User-Agent": "llarp-ghcr-cleanup",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["token"]


def collect_referenced_digests(
    owner: str,
    package: str,
    root_digests: list[str],
    ghcr_token: str,
) -> set[str]:
    """Walk OCI image indexes / manifest lists for all kept tagged versions."""
    repo = f"{owner.lower()}/{package.lower()}"
    referenced: set[str] = set()
    queue = list(root_digests)
    visited: set[str] = set()

    log(f"Inspecting OCI manifests for {len(root_digests)} kept tagged version(s)...")
    while queue:
        digest = queue.pop()
        if digest in visited:
            continue
        visited.add(digest)

        url = f"https://ghcr.io/v2/{repo}/manifests/{digest}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {ghcr_token}",
                "Accept": MANIFEST_ACCEPT,
                "User-Agent": "llarp-ghcr-cleanup",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            manifest = json.loads(resp.read().decode("utf-8"))

        children = [c["digest"] for c in (manifest.get("manifests") or []) if c.get("digest")]
        if children:
            log(f"  index {digest}: protects {len(children)} child manifest(s)")
        for child_digest in children:
            referenced.add(child_digest)
            if child_digest not in visited:
                queue.append(child_digest)

    return referenced


def parse_timestamp(raw: str) -> datetime:
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def is_referrer_only(tags: list[str]) -> bool:
    return bool(tags) and all(REFERRER_TAG_RE.match(t) for t in tags)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True, help="GitHub user or org owning the package")
    parser.add_argument(
        "--owner-type",
        choices=("User", "Organization"),
        default="User",
        help="Account type of --owner",
    )
    parser.add_argument("--package", required=True, help="GHCR container package name")
    parser.add_argument(
        "--max-age-days",
        type=int,
        default=14,
        help="Delete unreferenced untagged versions older than this many days",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print versions that would be deleted without deleting them",
    )
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("Error: GITHUB_TOKEN environment variable is required", file=sys.stderr)
        return 1

    owner_enc = urllib.parse.quote(args.owner, safe="")
    pkg_enc = urllib.parse.quote(args.package, safe="")
    scope = "orgs" if args.owner_type == "Organization" else "users"
    base_url = f"https://api.github.com/{scope}/{owner_enc}/packages/container/{pkg_enc}/versions"

    log(
        f"Starting GHCR cleanup for {args.owner}/{args.package} "
        f"(owner_type={args.owner_type}, max_age_days={args.max_age_days}, dry_run={args.dry_run})"
    )
    versions = list_package_versions(base_url, token)
    log(f"Found {len(versions)} total package version(s) for {args.owner}/{args.package}")

    kept_tagged_digests: list[str] = []
    referrer_candidates: list[dict] = []
    untagged_candidates: list[dict] = []
    untagged_recent = 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.max_age_days)

    for v in versions:
        tags = v.get("metadata", {}).get("container", {}).get("tags") or []
        if is_referrer_only(tags):
            referrer_candidates.append(v)
        elif not tags:
            ts_str = v.get("updated_at") or v.get("created_at")
            if ts_str and parse_timestamp(ts_str) < cutoff:
                untagged_candidates.append(v)
            else:
                untagged_recent += 1
        else:
            kept_tagged_digests.append(v["name"])

    log(
        f"Classification: kept_tagged={len(kept_tagged_digests)}, "
        f"referrer_only={len(referrer_candidates)}, "
        f"untagged_old={len(untagged_candidates)}, "
        f"untagged_recent={untagged_recent}"
    )

    referenced_digests: set[str] = set()
    if kept_tagged_digests and (referrer_candidates or untagged_candidates):
        log("Requesting GHCR pull token...")
        ghcr_token = get_ghcr_pull_token(args.owner, args.package, token)
        referenced_digests = collect_referenced_digests(
            args.owner, args.package, kept_tagged_digests, ghcr_token
        )
        log(
            f"Protected {len(kept_tagged_digests)} tagged version(s) "
            f"and {len(referenced_digests)} referenced child manifest(s)"
        )

    to_delete: list[tuple[str, dict]] = []
    for v in referrer_candidates:
        if v["name"] not in referenced_digests:
            to_delete.append(("referrer-tag", v))
    for v in untagged_candidates:
        if v["name"] not in referenced_digests:
            to_delete.append(("untagged", v))

    log(f"Selected {len(to_delete)} version(s) for deletion (dry_run={args.dry_run})")

    deleted = 0
    skipped = 0
    total = len(to_delete)
    for idx, (reason, v) in enumerate(to_delete, start=1):
        vid = v["id"]
        digest = v["name"]
        tags = v.get("metadata", {}).get("container", {}).get("tags") or []
        updated = v.get("updated_at") or v.get("created_at") or ""
        if args.dry_run:
            log(f"[dry-run {idx}/{total}] Would delete id={vid} reason={reason} updated={updated} digest={digest} tags={tags}")
            continue

        try:
            github_request(f"{base_url}/{vid}", token, method="DELETE")
            log(f"[{idx}/{total}] Deleted id={vid} reason={reason} updated={updated} digest={digest} tags={tags}")
            deleted += 1
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            if exc.code in (400, 404):
                print(f"[{idx}/{total}] Skipping id={vid} ({exc.code}): {err_body}", file=sys.stderr, flush=True)
                skipped += 1
            else:
                print(f"[{idx}/{total}] Failed to delete id={vid} ({exc.code}): {err_body}", file=sys.stderr, flush=True)
                return 1

    if not args.dry_run:
        log(f"Cleanup complete: deleted={deleted}, skipped={skipped}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
