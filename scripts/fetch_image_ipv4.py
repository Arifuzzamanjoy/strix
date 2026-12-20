#!/usr/bin/env python3
# ruff: noqa: PTH103, PTH110, PTH123, S603, S607, T201
"""IPv4-only fetch of an OCI image from a registry into an OCI layout.

Fallback for hosts whose `docker pull` breaks over IPv6 (e.g. ghcr.io returning
"connection reset by peer"). Downloads every blob over IPv4 with curl -4,
verifies each sha256, builds an OCI layout, and prints the layout dir on stdout
so the caller can `tar | docker load` it.

Usage:  python3 -I fetch_image_ipv4.py <out-dir> <image-ref>
        image-ref like  ghcr.io/usestrix/strix-sandbox:1.4.2
Only the linux/amd64 sub-manifest is fetched from a multi-arch index.
"""

import concurrent.futures as cf
import hashlib
import json
import os
import subprocess
import sys


ARCH = os.environ.get("STRIX_FETCH_ARCH", "amd64")


def parse_ref(ref: str):
    # registry/host[:port]/repo...[:tag]
    first, _, rest = ref.partition("/")
    if "." not in first and ":" not in first and first != "localhost":
        # no registry host given -> default to docker hub (not expected here)
        host, repo_tag = "registry-1.docker.io", ref
    else:
        host, repo_tag = first, rest
    repo, sep, tag = repo_tag.rpartition(":")
    if not sep or "/" in tag:  # the ':' belonged to a port, not a tag
        repo, tag = repo_tag, "latest"
    return host, repo, tag


def main():
    out, ref = sys.argv[1], sys.argv[2]
    host, repo, tag = parse_ref(ref)
    blobs_dir = f"{out}/blobs/sha256"
    os.makedirs(blobs_dir, exist_ok=True)

    def curl(*a, t="60"):
        return subprocess.run(
            ["curl", "-4", "-fsSL", "--retry", "5", "--retry-all-errors", "--max-time", t, *a],
            capture_output=True,
            check=True,
        ).stdout

    def auth():
        # Anonymous pull token. ghcr.io and Docker Hub both honour this flow.
        url = (
            f"https://{host}/token?scope=repository:{repo}:pull"
            if host != "registry-1.docker.io"
            else f"https://auth.docker.io/token?service=registry.docker.io"
            f"&scope=repository:{repo}:pull"
        )
        tok = json.loads(curl(url)).get("token") or json.loads(curl(url)).get("access_token")
        return ["-H", f"Authorization: Bearer {tok}"]

    accept = (
        "Accept: application/vnd.oci.image.index.v1+json,"
        "application/vnd.docker.distribution.manifest.list.v2+json,"
        "application/vnd.oci.image.manifest.v1+json,"
        "application/vnd.docker.distribution.manifest.v2+json"
    )

    def manifest(r):
        return curl(*auth(), "-H", accept, f"https://{host}/v2/{repo}/manifests/{r}")

    def sha(p):
        with open(p, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()

    raw = manifest(tag)
    m = json.loads(raw)
    if "manifests" in m:  # multi-arch index -> pick our platform
        d = next(
            x
            for x in m["manifests"]
            if x["platform"]["architecture"] == ARCH and x["platform"]["os"] == "linux"
        )
        raw = manifest(d["digest"])
        assert "sha256:" + hashlib.sha256(raw).hexdigest() == d["digest"], "index digest mismatch"
        m = json.loads(raw)

    top = hashlib.sha256(raw).hexdigest()
    with open(f"{blobs_dir}/{top}", "wb") as f:
        f.write(raw)

    def get(x):
        n = x["digest"].split(":")[1]
        p = f"{blobs_dir}/{n}"
        if not (os.path.exists(p) and sha(p) == n):
            curl(*auth(), "-o", p, f"https://{host}/v2/{repo}/blobs/{x['digest']}", t="1800")
            assert sha(p) == n, "checksum mismatch " + n

    blobs = list({x["digest"]: x for x in [m["config"], *m["layers"]]}.values())
    with cf.ThreadPoolExecutor(3) as e:
        list(e.map(get, blobs))
    print(f"all {len(blobs)} blobs downloaded and verified", file=sys.stderr, flush=True)

    with open(f"{out}/oci-layout", "w") as f:
        json.dump({"imageLayoutVersion": "1.0.0"}, f)
    with open(f"{out}/index.json", "w") as f:
        json.dump(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": m["mediaType"],
                        "digest": "sha256:" + top,
                        "size": len(raw),
                        "platform": {"os": "linux", "architecture": ARCH},
                        "annotations": {
                            "io.containerd.image.name": ref,
                            "org.opencontainers.image.ref.name": tag,
                        },
                    }
                ],
            },
            f,
        )
    # stdout = the layout dir, for the caller to tar | docker load
    print(out)


if __name__ == "__main__":
    main()
