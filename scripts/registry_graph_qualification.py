#!/usr/bin/env python3
"""Measure independently verified public Lean package consumption with stock Lake."""

import argparse
import json
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import time

import registry_qualification as q
from registry_graph_evidence import (
    qualify_graph_package,
    recheck_exact_current,
    validate_coordinates,
)
from registry_final_worker import qualify_final_worker
from registry_graph_trial import (
    FIXTURES,
    FINAL_REV,
    git_env,
    measure_graph,
    validate_final_lock,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-manifest", required=True)
    parser.add_argument("--build-profile", required=True)
    parser.add_argument(
        "--coordinates-json",
        required=True,
        help="Exact three public admission coordinates",
    )
    parser.add_argument("--final-verification", required=True)
    parser.add_argument("--log-key-hex", required=True)
    parser.add_argument("--lean-root", required=True, type=Path)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    q.require(
        all(
            q.hex_id(v)
            for v in (args.toolchain_manifest, args.build_profile, args.log_key_hex)
        ),
        "exact lowercase SHA-256 and independent log public key required",
    )
    q.require(len(args.coordinates_json) <= 4096, "coordinates exceed bound")
    coords = validate_coordinates(q.decode(args.coordinates_json.encode()))
    q.require(
        platform.system() == "Linux" and platform.machine() == "x86_64",
        "qualification requires exact Linux amd64 toolchain",
    )
    openssl = shutil.which("openssl")
    q.require(openssl, "OpenSSL is required for independent Ed25519 verification")

    prior, deliveries, tools = {}, [], None
    start = time.monotonic()
    for fixture in FIXTURES:
        admission, manifest, toolchain, delivery = qualify_graph_package(
            q.https_get,
            fixture,
            coords[fixture.package],
            args.toolchain_manifest,
            args.build_profile,
            args.log_key_hex,
            openssl,
            prior,
        )
        q.require(
            tools is None or tools == toolchain, "package toolchain manifests differ"
        )
        tools = toolchain
        prior[fixture.package] = (admission, manifest)
        deliveries.append(delivery)
    final_lock = subprocess.check_output(
        ["git", "show", f"{FINAL_REV}:registry-final/lake-manifest.json"],
        cwd=args.repo,
        env=git_env(),
        timeout=15,
    )
    q.require(len(final_lock) <= 1 << 20, "Final source lock exceeds bound")
    validate_final_lock(q.decode(final_lock))
    final = qualify_final_worker(
        q.https_get,
        args.final_verification,
        q.sha(final_lock),
        args.build_profile,
        args.log_key_hex,
        openssl,
        prior,
    )
    evidence_seconds = time.monotonic() - start

    start = time.monotonic()
    toolchain_readback = q.verify_toolchain(args.lean_root, tools)
    _, revision = q.run([args.lean_root / "bin/lean", "--githash"], args.repo)
    q.require(revision.strip() == q.LEAN_REV, "installed Lean revision differs")
    toolchain_seconds = time.monotonic() - start
    metrics = measure_graph(
        args.repo.resolve(), args.lean_root.resolve(), deliveries, q.https_get
    )
    recheck_exact_current(
        q.https_get, args.toolchain_manifest, args.build_profile, prior
    )
    report = json.dumps(
        {
            "schema": "qed.registry-graph-external-qualification/v1",
            "client": FINAL_REV,
            "final_worker": final,
            "toolchain_manifest_sha256": args.toolchain_manifest,
            "build_profile_sha256": args.build_profile,
            "admissions": {f.package: prior[f.package][0] for f in FIXTURES},
            "evidence_seconds": evidence_seconds,
            "toolchain_check_seconds": toolchain_seconds,
            "toolchain_readback": toolchain_readback,
            "metrics": metrics,
        },
        indent=2,
    )
    with args.report.open("x", encoding="utf-8") as output:
        output.write(report + "\n")
    print(report)


if __name__ == "__main__":
    try:
        main()
    except (
        q.QualificationError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"Qualification failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
