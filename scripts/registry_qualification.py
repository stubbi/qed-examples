#!/usr/bin/env python3
"""Qualify one exact public registry admission with unmodified Lake 4.33.1.

No credentials, mutation, latest-version selection, or network-fallback builds.
The loopback relay checks the sealed transport's SHA-256 before Lake can unpack
any downloaded archive. Only the signed package's GET URLs are reachable.
"""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlencode


BASE_REV = "a75bd8e76dd1408413ea763571fb7454d99476b4"
CLIENT_REV = "95d68147114447f34837db17462fc433c297aec2"
REPO = "github.com/stubbi/qed-examples"
PACKAGE = "qed_registry_base"
SUBDIR = "registry-base"
MODULES = {"QedRegistryBase", "QedRegistryListSum", "QedRegistryScalar"}
RELEASE = "leanprover/lean4:v4.33.1"
LEAN_REV = "819816b2e0a3bf405af45ae5c7af2491d8f5bee6"
DISTRIBUTION = "890afd185370f85666025b883914ab4f4b339136f8c96167b69cfb62aecaf235"
PLATFORM = {"os": "linux", "architecture": "amd64", "variant": ""}
ORIGIN = "qedsquare.com"
MAX_OBJECT = 16 << 20
MAX_ATTESTATION = 8 << 20
MAX_SUFFIX = 4096
MAX_COVERAGE = 8 << 20
MAX_VIEW = 32 << 20
MAX_COVERAGE_VIEWS = 512 << 20
KERNELS = {"kernel:lean-4.33.1", "kernel:lean4lean-4.33.1"}
ADVISORY = {"kernel:lean-default-4.36", "kernel:lean-paranoid-4.36",
            "kernel:nanoda-4.36", "kernel:con-leche-4.36", "kernel:con-ron-4.36"}
OBSERVERS = {"lean": "lean", "lean4_lean": "lean4lean"}
STRICT_HASHES = {"submitted_job_spec_sha256", "admitted_job_spec_sha256",
                 "final_job_spec_sha256", "pod_spec_sha256", "pod_labels_sha256",
                 "job_uid_sha256", "pod_uid_sha256", "terminal_status_sha256"}


class QualificationError(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise QualificationError(reason)


def hex_id(value, length=64):
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    """The QED attestation's integer/string canonical JSON subset (RFC 8785)."""
    def encode(v):
        if isinstance(v, dict):
            return "{" + ",".join(encode(k) + ":" + encode(v[k])
                                 for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
        if isinstance(v, list):
            return "[" + ",".join(map(encode, v)) + "]"
        require(not isinstance(v, float), "non-integer canonical JSON number")
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return encode(value).encode("utf-8")


def decode(data):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    def reject(_):
        raise QualificationError("nonfinite JSON numeric value")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=reject)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise QualificationError("invalid JSON reply") from exc


def checked_bytes(data, expected, size=None):
    require(hex_id(expected) and sha(data) == expected, "object SHA-256 differs")
    require(size is None or (type(size) is int and len(data) == size), "object size differs")
    return data


def descriptor(data, expected, size=None):
    parsed = decode(checked_bytes(data, expected, size))
    require(isinstance(parsed, dict) and canonical(parsed) == data, "noncanonical descriptor")
    return parsed


def https_get(path, cap):
    # Every path is constructed locally from fixed strings and checked hex identities.
    require(path.startswith("/api/v1/") and 0 < cap <= MAX_OBJECT, "invalid request")
    conn = http.client.HTTPSConnection(ORIGIN, timeout=30)
    try:
        conn.request("GET", path, headers={"Accept-Encoding": "identity", "User-Agent": "QED-registry-qualification/1"})
        reply = conn.getresponse()
        require(reply.status == 200 and reply.getheader("Content-Encoding") in (None, "identity"),
                f"GET {path.split('?')[0]} returned {reply.status}")
        length = reply.getheader("Content-Length")
        require(length is None or (length.isdigit() and int(length) <= cap), "object exceeds read bound")
        raw = reply.read(cap + 1)
        require(len(raw) <= cap and (length is None or int(length) == len(raw)), "invalid object length")
        return raw
    finally:
        conn.close()


def verify_head(head, public_hex, openssl):
    require(hex_id(public_hex), "expected independently pinned raw Ed25519 public key")
    public = bytes.fromhex(public_hex)
    seq, value = head.get("seq"), head.get("head")
    require(type(seq) is int and seq > 0 and hex_id(value)
            and head.get("key_id") == "ed25519:" + sha(public)[:16], "signed head identity differs")
    message = f"qed-log-head/v1\n{seq}\n{value}".encode()
    require(head.get("signed_message") == message.decode(), "signed head message differs")
    try:
        signature = base64.b64decode(head["signature_base64"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise QualificationError("invalid signed head signature encoding") from exc
    require(len(signature) == 64, "invalid signed head signature length")
    # RFC 8410 SubjectPublicKeyInfo for the independently pinned raw Ed25519 key.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        pub, msg, sig = (root / name for name in ("public.der", "message", "signature"))
        pub.write_bytes(bytes.fromhex("302a300506032b6570032100") + public)
        msg.write_bytes(message)
        sig.write_bytes(signature)
        result = subprocess.run([openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                                 "-inkey", str(pub), "-rawin", "-in", str(msg), "-sigfile", str(sig)],
                                capture_output=True, timeout=10)
    require(result.returncode == 0, "signed head failed independent Ed25519 verification")


def verify_chain(fetch_json, previous, seq, head, attestation, entry_sha, verification):
    require(hex_id(previous) and type(seq) is int and seq > 0 and
            seq <= head["seq"] < seq + MAX_SUFFIX, "signed inclusion outside qualification bound")
    start = seq
    while seq <= head["seq"]:
        limit = min(1000, head["seq"] - seq + 1)
        entries = fetch_json("/api/v1/log/entries?" + urlencode({"after": seq - 1, "limit": limit}))["entries"]
        require(isinstance(entries, list) and 0 < len(entries) <= limit, "incomplete signed log page")
        for entry in entries:
            require(entry["seq"] == seq and entry["prev"] == previous and
                    hex_id(entry["attestation_sha256"]) and
                    sha(canonical({k: entry[k] for k in ("seq", "prev", "attestation_sha256")})) == entry["entry_sha256"],
                    "signed log chain differs")
            if seq == start:
                require(entry["attestation_sha256"] == attestation and entry["entry_sha256"] == entry_sha and
                        entry["verification_id"] == verification and entry["result"] == "pass" and entry["fixture"] is False,
                        "signed public target differs")
            previous = entry["entry_sha256"]
            seq += 1
    require(previous == head["head"], "signed inclusion does not reach checked head")


def mapping_roster(raw, transport, manifest):
    require(transport.get("schema") == "qed.lake-transport/v1" and
            transport.get("package_version_sha256") == manifest, "transport identity differs")
    checked_bytes(raw, transport["mapping_sha256"], transport["mapping_bytes"])
    lines = raw.removesuffix(b"\n").split(b"\n")
    archives = transport["archives"]
    require(lines[0] == b'"2026-03-17"' and 1 <= len(archives) <= 16 and
            len(lines) == len(archives) + 1, "stock mapping format or cardinality differs")
    roster, inputs = {}, set()
    for line, archive in zip(lines[1:], archives):
        row = decode(line)
        input_hash, lake_hash = archive["input_hash"], archive["lake_hash"]
        require(len(line) <= 128 and hex_id(input_hash, 16) and hex_id(lake_hash, 16) and
                row == [input_hash, lake_hash + ".ltar"] and
                input_hash not in inputs and lake_hash not in roster and hex_id(archive["sha256"]) and
                type(archive["bytes"]) is int and 0 < archive["bytes"] <= MAX_OBJECT,
                "mapping row or archive identity differs")
        inputs.add(input_hash)
        roster[lake_hash] = (archive["sha256"], archive["bytes"])
    return roster


def manifest_files(manifest, toolchain, target_platform=PLATFORM, *,
                   source_identity=(REPO, BASE_REV, SUBDIR, PACKAGE), own_modules=MODULES, dependency_edges=()):
    build = manifest["build"]
    require(manifest["schema"] == "qed.package-version/v2" and build["schema"] == "qed.package-build/v2" and
            (build["repository"], build["commit"], build["subdirectory"], build["package"]) ==
            source_identity and build["toolchain_manifest_sha256"] == toolchain and
            build["platform"] == target_platform and build["dependency_edges"] == list(dependency_edges) and build["declared_inputs"] == [] and
            sha(canonical(build)) == manifest["build_key"] and manifest["mount_layout"]["version"] == "registry-v1",
            "exact package build identity differs")
    files = manifest["files"]
    require(0 < len(files) <= 128, "sample file roster exceeds bound")
    by_path = {}
    for record in files:
        path = record["path"]
        # This fixed sample has only simple names and build paths.
        require(isinstance(path, str) and len(path) <= 256 and
                all(p not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]+", p) for p in path.split("/")) and
                path not in by_path and hex_id(record["sha256"]) and type(record["size"]) is int and
                0 <= record["size"] <= MAX_OBJECT, "invalid package file")
        by_path[path] = record
    modules = manifest["modules"]
    require(len(modules) == len(own_modules) and {m["identity"]["module"] for m in modules} == set(own_modules),
            "ordinary module roster differs")
    olean = {}
    for module in modules:
        name = module["identity"]["module"]
        path = f".lake/build/lib/lean/{name}.olean"
        record = by_path[path]
        require(module["identity"]["toolchain_manifest_sha256"] == toolchain and
                len(module["parts"]) == 1 and module["parts"][0] ==
                {"kind": "olean", "path": path, "sha256": record["sha256"]} and record["role"] == "module",
                "ordinary module bytes differ from manifest")
        olean[path] = (record["sha256"], record["size"])
    require({p for p, f in by_path.items() if f["role"] == "module"} == set(olean),
            "unselected module part")
    return by_path, olean


def validate_archive_readback(readback, transport, by_path, *, own_modules=MODULES):
    """Bind each independently restored archive to its signed ordinary module."""
    require(readback["schema"] == "qed.lake-archive-readback/v1" and
            len(readback["records"]) == len(transport["archives"]) == len(own_modules),
            "archive readback roster differs")
    seen = set()
    for row, archive in zip(readback["records"], transport["archives"]):
        name = row["module"]
        require(name in own_modules and name not in seen and
                (row["input_hash"], row["lake_hash"], row["archive_sha256"], row["archive_bytes"]) ==
                (archive["input_hash"], archive["lake_hash"], archive["sha256"], archive["bytes"]),
                "restored archive identity differs from stock transport")
        seen.add(name)
        paths = [f".lake/build/ir/{name}.c", f".lake/build/lib/lean/{name}.ilean",
                 f".lake/build/lib/lean/{name}.olean"]
        expected = [{"path": path, "bytes": by_path[path]["size"], "sha256": by_path[path]["sha256"]}
                    for path in paths]
        require(row["files"] == expected, "restored archive files differ from manifest")
        hashes = [by_path[path]["lake_hash"] for path in paths]
        require(all(hex_id(h, 16) for h in hashes), "restored Lake content index differs")
        trace = row["trace_json"]
        require(isinstance(trace, str) and len(trace) <= 4096, "restored trace exceeds bound")
        require(decode(trace.encode()) == {
            "schemaVersion": "2025-09-10", "depHash": archive["input_hash"],
            "outputs": {"m": False, "o": [hashes[2] + ".olean"],
                        "i": hashes[1] + ".ilean", "c": hashes[0] + ".c"}},
            "restored trace does not name exact dependency and member indexes")


def pinned_image(image):
    if not isinstance(image, str):
        return None
    # Same immutable repository and optional canonical release tag as the Rust reader.
    match = re.fullmatch(r"ghcr\.io/stubbi/qed-verify(?::main-[0-9]{14}-[0-9a-f]{7})?@sha256:([0-9a-f]{64})", image)
    return match[1] if match else None


def check_isolated_step(step, image):
    """Check sealed actual terminal Job/Pod evidence, including every dispatched retry."""
    require(step["image"] == image and step["sandbox"] == "job:gvisor-qed" and
            step["verdict"] == "ok" and type(step["exit_code"]) is int and
            step["exit_code"] == 0 and step.get("signal") is None,
            f"isolated step differs: {step['name']}")
    timing = step["outputs"].get("kubernetes_timing")
    require(isinstance(timing, dict) and isinstance(timing.get("attempts"), list),
            "required actual Kubernetes timing is missing")
    require(all(isinstance(a, dict) for a in timing["attempts"]), "invalid Job attempt record")
    dispatched = [a for a in timing["attempts"] if a.get("job_elapsed_ms") is not None]
    require(dispatched, "required isolated step has no actual dispatched Job")
    last = dispatched[-1]
    require(type(last.get("job_exit_code")) is int and last["job_exit_code"] == step["exit_code"] and
            last.get("job_signal") == step.get("signal") and last.get("job_timed_out") is False,
            "last dispatched Job does not match the terminal step")
    digest = pinned_image(image)
    require(digest is not None, "attested verifier image is not immutable")
    for attempt in dispatched:
        elapsed = attempt["job_elapsed_ms"]
        require(type(elapsed) is int and 0 <= elapsed <= (1 << 64) - 1,
                "invalid Job elapsed time")
        pod = attempt.get("pod_timing")
        readback = pod.get("strict_dependency_readback") if isinstance(pod, dict) else None
        require(isinstance(readback, dict) and
                set(readback) == STRICT_HASHES | {"schema", "image", "image_id", "exit_code", "signal"} and
                readback["schema"] == "qed.strict-dependency-job-readback/v1" and
                all(hex_id(readback[k]) for k in STRICT_HASHES) and
                readback["job_uid_sha256"] != readback["pod_uid_sha256"] and
                readback["image"] == image, "missing or inconsistent actual strict Job/Pod readback")
        runtime = readback["image_id"]
        require(isinstance(runtime, str) and
                (pinned_image(runtime.removeprefix("docker-pullable://")) == digest or
                 runtime in ("sha256:" + digest, "containerd://sha256:" + digest)),
                "actual runtime image identity differs")
        for key, value in (("exit_code", attempt.get("job_exit_code")), ("signal", attempt.get("job_signal"))):
            require((value is None or type(value) is int and -(1 << 31) <= value < 1 << 31) and
                    type(readback[key]) is type(value) and readback[key] == value,
                    "actual readback terminal result differs")


def qualified_steps(steps, claim, image):
    require(pinned_image(image) is not None, "attested verifier image is not immutable")
    require(isinstance(steps, list) and 0 < len(steps) <= 64 and
            all(isinstance(s, dict) and isinstance(s.get("name"), str) and
                type(s.get("idx")) is int and s["idx"] == i and type(s.get("counts")) is bool
                for i, s in enumerate(steps)), "invalid sealed step sequence")
    by_name = {step["name"]: step for step in steps}
    require(len(by_name) == len(steps) and
            all(s["verdict"] == "ok" for s in steps if s["counts"]) and
            {name for name, s in by_name.items() if s.get("kind") == "kernel" or name.startswith("kernel:")}
            == KERNELS | ADVISORY and
            claim.get("kernels") == {name: "ok" for name in KERNELS | ADVISORY},
            "qualified kernel roster or claim differs")
    required = {
        "build:registry-project": ("build", True),
        "check:modules": ("analyze", True),
        "export:project": ("export", True),
        "measure:registry-lake-file-hashes": ("analyze", False),
        "measure:registry-lake-archive-readback": ("analyze", False),
        **{f"observe:registry-package:{label}": ("analyze", False) for label in OBSERVERS.values()},
        **{name: ("kernel", name in KERNELS) for name in KERNELS | ADVISORY},
    }
    for name, (kind, counts) in required.items():
        step = by_name.get(name)
        require(step is not None and step.get("kind") == kind and step["counts"] is counts,
                f"required isolated step differs: {name}")
        check_isolated_step(step, image)
    for name, kind, counts in (("analyze", "analyze", True), ("capture:registry-package", "analyze", False),
                               ("seal", "seal", True)):
        step = by_name.get(name)
        require(step is not None and step.get("kind") == kind and step["counts"] is counts and
                step["verdict"] == "ok", f"required trusted step differs: {name}")
        if name != "seal":
            require(step.get("sandbox") == "trusted" and step.get("image") == image and
                    type(step.get("exit_code")) is int and step["exit_code"] == 0 and step.get("signal") is None,
                    f"trusted step differs: {name}")
    position = {name: s["idx"] for name, s in by_name.items()}
    analyze, stock = position["analyze"], position["measure:registry-lake-file-hashes"]
    require(position["build:registry-project"] < position["check:modules"] <
            position["export:project"] < analyze and
            stock < position["measure:registry-lake-archive-readback"] <
            position["capture:registry-package"] < position["seal"], "qualified step order differs")
    kernels = [position[name] for name in KERNELS | ADVISORY]
    require(analyze < min(kernels) and
            all(max(kernels) < position[f"observe:registry-package:{label}"] < stock for label in OBSERVERS.values()),
            "required kernel and observer ordering differs")
    return by_name


def validate_coverage_profile(coverage, by_name, *, own_modules=MODULES, replay_modules=None):
    own_names = sorted(own_modules)
    names = sorted(own_modules if replay_modules is None else replay_modules)
    check = by_name["check:modules"]["outputs"]
    require(check.get("root_imports") == names and hex_id(coverage["root_olean_sha256"]) and
            coverage["root_olean_sha256"] == check["root_olean_sha256"] and
            type(coverage["root_olean_bytes"]) is int and 0 < coverage["root_olean_bytes"] <= MAX_VIEW and
            coverage["root_olean_bytes"] == check["root_olean_bytes"],
            "sealed synthetic root differs from coverage")
    export = coverage["axioms"]["export_sha256"]
    require(hex_id(export) and by_name["analyze"]["outputs"].get("project_export_sha256") == export and
            [m["module"] for m in coverage["axioms"]["modules"]] == names,
            "sealed axiom evidence or export differs")
    for name in KERNELS | ADVISORY:
        step = by_name[name]
        outputs = step["outputs"]
        fresh = name in KERNELS
        require(hex_id(outputs.get("binary_sha256")) and outputs.get("input") == ("fresh" if fresh else "export"),
                f"qualified kernel identity differs: {name}")
        if fresh:
            require(isinstance(step.get("command"), list) and step["command"][-2:] == ["--fresh", "QedRoot"],
                    "counted fresh kernel did not replay the complete root")
        else:
            require(outputs.get("export_sha256") == export and
                    not {"checked_export_sha256", "left_out_unsafe", "left_out_partial", "left_out"} & outputs.keys(),
                    "advisory kernel did not check the exact complete export")
    expected = {(observer, target): (label, i) for observer, label in OBSERVERS.items()
                for i, target in enumerate(own_names + ["QedRoot"])}
    views = coverage["views"]
    require(isinstance(views, list) and len(views) == len(expected), "sealed coverage view roster differs")
    total = 0
    for view in views:
        require(set(view) == {"observer", "target", "mode", "step", "file"},
                "sealed coverage view shape differs")
        target = view["target"]
        key = (view["observer"], target)
        require(key in expected, "unselected or repeated sealed coverage view")
        label, i = expected.pop(key)
        observe = by_name[f"observe:registry-package:{label}"]
        file = view["file"]
        require(observe["outputs"].get("modules") == own_names and hex_id(observe["outputs"].get("binary_sha256")) and
                view["mode"] == ("fresh" if target == "QedRoot" else "module") and
                type(view["step"]) is int and view["step"] == observe["idx"] and
                isinstance(file, dict) and set(file) == {"path", "bytes", "sha256"} and
                file["path"] == f"registry-capture/evidence/{label}-{i}.json" and
                type(file["bytes"]) is int and 0 < file["bytes"] <= MAX_VIEW and hex_id(file["sha256"]),
                "sealed coverage file or observer identity differs")
        total += file["bytes"]
        require(total <= MAX_COVERAGE_VIEWS, "sealed coverage view aggregate exceeds bound")
    archive = by_name["measure:registry-lake-archive-readback"]["outputs"]
    require(hex_id(archive.get("binary_sha256")) and
            archive.get("archive_readback_sha256") == sha(canonical(coverage["archive_readback"])),
            "signed independent archive readback step differs")


def qualify_exact_evidence(fetch, toolchain, manifest_sha, transport_sha, verification, log_key, openssl,
                           *, source_identity=(REPO, BASE_REV, SUBDIR, PACKAGE),
                           own_modules=MODULES, replay_modules=None, profile=None, dependency_edges=(),
                           lineage_check=None):
    repository, revision, directory, package_name = source_identity
    json_get = lambda p: decode(fetch(p, MAX_ATTESTATION))
    coordinates = {"repository": repository, "commit": revision, "subdirectory": directory,
                   "toolchain_manifest_sha256": toolchain, "limit": 16}
    if profile is not None:
        require(hex_id(profile), "exact build profile differs")
        coordinates["build_profile_sha256"] = profile
    query = urlencode(coordinates)
    discovery = json_get("/api/v1/packages/resolve?" + query)
    require(discovery["has_more"] is False and
            (profile is None or (discovery["ambiguous"] is False and len(discovery["admissions"]) == 1)),
            "truncated or ambiguous exact-profile package discovery")
    selected = [a for a in discovery["admissions"] if (a["manifest_sha256"], a["transport_sha256"], a["verification_id"]) ==
                (manifest_sha, transport_sha, verification)]
    require(len(selected) == 1, "exact public admission was not uniquely found")
    admission = selected[0]
    require(profile is None or admission.get("build_profile_sha256") == profile,
            "resolved build profile differs")
    require(admission["status"] == "verified" and admission["signing_key_sha256"] == sha(bytes.fromhex(log_key)),
            "public admission or key differs")
    record = json_get(f"/api/v1/verifications/{verification}")
    att = record["attestation"]
    require(record["id"] == verification and record["result"] == "pass" and record["sealed"] is True and
            record["fixture"] is False and record["attestation_sha256"] == admission["attestation_sha256"] ==
            att["attestation_sha256"] == sha(canonical({k: v for k, v in att.items() if k != "attestation_sha256"})),
            "sealed passing verification differs")
    require(att["schema"] == "qed.attestation/v3" and att["run"]["run_id"] == admission["run_id"] and
            att["run"]["finished_at"] == admission["finished_at"] and
            att["run"]["runner"] == att["run"]["operated_by"] == "qed" and att["claim"]["result"] == "pass" and
            att["claim"]["conditional"] is False and att.get("research_dependency") is None,
            "ordinary independently checked producer evidence differs")
    subject, env = att["subject"], att["environment"]
    require(subject["kind"] == "project" and subject["repo"] in ("https://" + repository, "https://" + repository + ".git") and
            subject["commit"] == revision and subject["path"] == directory and subject["toolchain_file"] == RELEASE and
            not subject.get("comparators") and env["toolchain"] == RELEASE and env["lean_githash"] == LEAN_REV and
            env["packages"] == {} and env["kernel_profile"] == "v4.33-fresh+v4.36-advisory",
            "attested repository or verification profile differs")
    head = record["head"]
    require(head["seq"] == admission["signed_head_seq"] and head["head"] == admission["signed_head_sha256"] and
            record["log"]["seq"] == admission["log_entry_seq"] and record["log"]["entry_sha256"] == admission["log_entry_sha256"],
            "admission log identity differs")
    verify_head(head, log_key, openssl)
    verify_chain(json_get, record["log"]["prev"], admission["log_entry_seq"], head, admission["attestation_sha256"],
                 admission["log_entry_sha256"], verification)

    image = env["images"]["verify"]
    steps = att["steps"]
    by_name = qualified_steps(steps, att["claim"], image)
    capture = by_name["capture:registry-package"]
    outputs = capture["outputs"]
    require(outputs["package_manifest_sha256"] == manifest_sha and outputs["lake_transport_sha256"] == transport_sha and
            outputs["coverage_sha256"] == admission["coverage_sha256"], "sealed package capture differs")

    root = f"/api/v1/packages/{manifest_sha}/{transport_sha}"
    get_object = lambda kind: fetch(f"{root}/objects/{kind}", MAX_OBJECT)
    package = descriptor(get_object("manifest"), manifest_sha)
    by_path, olean = manifest_files(package, toolchain, source_identity=source_identity,
                                    own_modules=own_modules, dependency_edges=dependency_edges)
    require(package["build_key"] == admission["build_key"] and
            by_path["lake-manifest.json"]["sha256"] == subject["manifest_sha256"], "source lock or build key differs")
    require(profile is None or package["build"]["build_profile_sha256"] == profile,
            "sealed build profile differs from exact resolution")
    profile_doc = descriptor(get_object("build_profile"), package["build"]["build_profile_sha256"])
    require(profile_doc == {"schema": "qed.registry-build-profile/v1", "recipe": "pure-lean-toml-offline-v1",
                        "release": RELEASE, "verifier_image_sha256": pinned_image(image)},
            "sealed build profile does not name the exact verifier image")
    build_outputs = by_name["build:registry-project"]["outputs"]
    require(build_outputs["registry_build_key"] == package["build_key"] and
            build_outputs["registry_source_tree_sha256"] == package["build"]["source_tree_sha256"] and
            build_outputs["registry_source_lock_sha256"] == subject["manifest_sha256"] and
            hex_id(build_outputs.get("registry_closure_sha256")) and
            (lineage_check is not None or build_outputs["registry_override_sha256"] is None),
            "sealed build inputs differ")
    transport = descriptor(get_object("transport"), transport_sha)
    coverage_query = urlencode({"verification_id": verification, "attestation_sha256": admission["attestation_sha256"]})
    require(type(outputs["coverage_bytes"]) is int and 0 < outputs["coverage_bytes"] <= MAX_COVERAGE,
            "sealed coverage exceeds bound")
    coverage = descriptor(get_object("coverage?" + coverage_query), admission["coverage_sha256"], outputs["coverage_bytes"])
    require((lineage_check is not None or coverage["schema"] == "qed.registry-package-coverage/v2") and
            coverage["package_manifest_sha256"] == manifest_sha and coverage["lake_transport_sha256"] == transport_sha and
            coverage["build_key"] == package["build_key"] and coverage["source_lock_sha256"] == subject["manifest_sha256"] and
            coverage["toolchain_manifest_sha256"] == toolchain and coverage["build_profile_sha256"] == package["build"]["build_profile_sha256"] and
            coverage["run_id"] == admission["run_id"] and coverage["image"] == image and
            coverage["preceding_step_sha256"] == [sha(canonical(s)) for s in steps[:capture["idx"]]],
            "sealed coverage report differs")
    validate_coverage_profile(coverage, by_name, own_modules=own_modules, replay_modules=replay_modules)
    validate_archive_readback(coverage["archive_readback"], transport, by_path, own_modules=own_modules)
    if lineage_check is not None:
        lineage_check(admission, package, coverage, build_outputs, by_name)
    tools = descriptor(get_object("toolchain_manifest"), toolchain)
    require(tools["schema"] == "qed.lean-toolchain/v1" and tools["release"] == RELEASE and
            tools["platform"] == PLATFORM and tools["distribution_sha256"] == DISTRIBUTION,
            "pinned Linux toolchain descriptor differs")
    # Read the stock mapping through exactly the same route Lake will use. The
    # timed trial fetches it independently again to avoid counting preflight as a cache hit.
    mapping = fetch(f"{root}/lake/revisions/{package_name}/{revision}.jsonl", MAX_OBJECT)
    archives = mapping_roster(mapping, transport, manifest_sha)
    require(len(archives) == len(own_modules), "sample archive roster differs")
    return admission, root, tools, by_path, olean, (sha(mapping), len(mapping)), archives, coverage, package


def qualify_evidence(fetch, toolchain, manifest_sha, transport_sha, verification, log_key, openssl):
    """The original single-package fixture contract."""
    return qualify_exact_evidence(fetch, toolchain, manifest_sha, transport_sha, verification, log_key, openssl)[:7]


@contextlib.contextmanager
def checked_relay(fetch, root, mapping, archives):
    """Expose only the exact selected stock routes, hashing before the first byte."""
    hits, errors = [], []
    mapping_path = f"/r/{PACKAGE}/{BASE_REV}.jsonl"
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.path == mapping_path:
                upstream = root + "/lake/revisions" + self.path[2:]
                key, expected = "mapping", mapping
            else:
                match = re.fullmatch(f"/a/{PACKAGE}/([0-9a-f]{{16}})\\.art", self.path)
                if match is None or match[1] not in archives:
                    errors.append("unselected stock request")
                    self.send_error(404)
                    return
                key, expected = match[1], archives[match[1]]
                upstream = root + "/lake/artifacts" + self.path[2:]
            if key in hits:
                errors.append("repeat stock request")
                self.send_error(409)
                return
            try:
                raw = checked_bytes(fetch(upstream, expected[1] or 1), *expected)
            except (QualificationError, OSError, http.client.HTTPException, TimeoutError):
                errors.append("stock response could not be verified")
                self.send_error(502)
                return
            hits.append(key)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(raw)

    class Relay(HTTPServer):
        pass
    with Relay(("127.0.0.1", 0), Handler) as server:
        server.port = server.server_port
        server.hits, server.errors = hits, errors
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def run(command, cwd, env=None, timeout=180):
    start = time.monotonic()
    result = subprocess.run([str(x) for x in command], cwd=cwd, env=env, timeout=timeout,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    text = result.stdout.decode("utf-8", errors="replace")
    require(len(result.stdout) <= 1 << 20, "command output exceeds qualification bound")
    require(result.returncode == 0, "command failed: " + str(command[0]) + "\n" + text[-4000:])
    return time.monotonic() - start, text


def clone_client(repo, root):
    """Copy only the reviewed client tree and pinned local Git dependency."""
    root.mkdir()
    _, listing = run(["git", "ls-tree", "-r", "--name-only", CLIENT_REV, "registry-client"], repo)
    names = listing.splitlines()
    require(len(names) == 7 and all(p.startswith("registry-client/") and
            re.fullmatch(r"[A-Za-z0-9_.-]+", p.split("/", 1)[1]) for p in names), "client source roster differs")
    for name in names:
        raw = subprocess.check_output(["git", "show", f"{CLIENT_REV}:{name}"], cwd=repo, timeout=10)
        require(len(raw) <= 1 << 20, "sample source exceeds bound")
        (root / name.split("/", 1)[1]).write_bytes(raw)
    package = root / ".lake/packages" / PACKAGE
    package.parent.mkdir(parents=True)
    run(["git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", repo, package], root)
    run(["git", "checkout", "--quiet", "--detach", BASE_REV], package)
    run(["git", "remote", "set-url", "origin", "https://" + REPO], package)
    _, revision = run(["git", "rev-parse", "HEAD"], package)
    require(revision.strip() == BASE_REV, "sample dependency Git commit differs")
    return package / SUBDIR


def verify_files(root, files):
    for path, (digest, size) in files.items():
        file = root / path
        require(file.is_file() and not file.is_symlink() and file.stat().st_size == size,
                "restored or source file size differs: " + path)
        require(sha(file.read_bytes()) == digest, "restored or source file SHA-256 differs: " + path)


def verify_toolchain(lean_root, tools):
    """Check installed executable and import bytes before measuring any build."""
    for binary in ("lean", "lake"):
        with (lean_root / "bin" / binary).open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == tools[binary + "_sha256"],
                    "installed tool binary differs from sealed manifest")
    modules = tools["modules"]
    require(0 < len(modules) <= 32768, "toolchain module count exceeds bound")
    suffix = {"olean": ".olean", "olean_server": ".olean.server", "olean_private": ".olean.private",
              "ir_sig": ".ir.sig", "ir": ".ir"}
    seen = set()
    total = 0
    for module in modules:
        name = module["module"]
        require(isinstance(name, str) and len(name) <= 512 and name not in seen and
                all(re.fullmatch(r"[A-Za-z0-9_']+", part) for part in name.split(".")),
                "invalid toolchain module identity")
        seen.add(name)
        parts = module["parts"]
        require([part["kind"] for part in parts] in (["olean"], list(suffix)),
                "toolchain part roster differs")
        for part in parts:
            path = lean_root / "lib/lean" / (name.replace(".", "/") + suffix[part["kind"]])
            require(path.is_file() and not path.is_symlink(), "installed toolchain part is unavailable")
            total += path.stat().st_size
            require(total <= 8 << 30, "toolchain read exceeds qualification bound")
            with path.open("rb") as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == part["sha256"],
                        "installed toolchain import part differs: " + name)
    return {"modules": len(modules), "bytes": total}


def lake_env(root, lean_root, config):
    for name in ("home", "tmp", "cache"):
        (root / name).mkdir()
    return {"PATH": str(lean_root / "bin") + ":/usr/bin:/bin", "LEAN_SYSROOT": str(lean_root),
            "LEAN_ABORT_ON_PANIC": "1", "LC_ALL": "C.UTF-8", "HOME": str(root / "home"),
            "TMPDIR": str(root / "tmp"), "LAKE_CONFIG": str(config), "LAKE_CACHE_DIR": str(root / "cache"),
            "LAKE_ARTIFACT_CACHE": "true", "LAKE_RESTORE_ARTIFACTS": "true",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"}


def measured_builds(fetch, repo, lean_root, root, by_path, olean, mapping, archives):
    lake = lean_root / "bin/lake"
    with tempfile.TemporaryDirectory(prefix="qed-external-lake-") as tmp:
        workspace = Path(tmp)
        sources = {p: (f["sha256"], f["size"]) for p, f in by_path.items() if f["role"] == "source"}
        restored = {p: (f["sha256"], f["size"]) for p, f in by_path.items()
                    if f["role"] in ("module", "lake") and p.endswith((".olean", ".ilean", ".c"))}
        require(all(restored.get(p) == v for p, v in olean.items()), "restored artifact roster differs")
        results = {}
        with checked_relay(fetch, root, mapping, archives) as relay:
            for mode in ("cold", "lazy"):
                trial = workspace / mode
                trial.mkdir()
                client = trial / "client"
                setup_start = time.monotonic()
                dependency = clone_client(repo, client)
                verify_files(dependency, sources)
                _, listing = run(["git", "ls-tree", "-r", "--name-only", BASE_REV, SUBDIR], dependency.parent)
                require({p.removeprefix(SUBDIR + "/") for p in listing.splitlines()} == set(sources),
                        "pinned source roster differs from sealed package")
                config = trial / "lake.toml"
                config.write_text("" if mode == "cold" else f'''cache.defaultService = "qed"
[[cache.service]]
name = "qed"
kind = "s3"
artifactEndpoint = "http://127.0.0.1:{relay.port}/a"
revisionEndpoint = "http://127.0.0.1:{relay.port}/r"
''')
                env = lake_env(trial, lean_root, config)
                results[f"{mode}_setup_seconds"] = time.monotonic() - setup_start
                require(not any((dependency / p).exists() for p in olean), "trial did not start with cold dependency")
                if mode == "lazy":
                    seconds, _ = run([lake, "cache", "get", "--service=qed", f"--scope={PACKAGE}",
                                      f"--rev={BASE_REV}", "--mappings-only"], dependency, env)
                    results["mapping_seconds"] = seconds
                    require(relay.hits == ["mapping"], "stock mapping was not fetched independently")
                command = [lake, "-v", "build"]
                if mode == "cold":
                    command.insert(1, "--no-cache")
                seconds, output = run(command, client, env)
                print(mode + " Lake build log:\n" + output)
                results[mode + "_build_seconds"] = seconds
                require((client / ".lake/build/lib/lean/QedRegistryClient.olean").is_file(), "downstream theorem did not build")
                built = set(re.findall(r"Built\s+(\w+)", output))
                fetched = set(re.findall(r"Fetched\s+(\w+)", output))
                if mode == "cold":
                    require(MODULES <= built and "QedRegistryClient" in built and not relay.hits,
                            "cold trial did not build all dependencies locally")
                else:
                    require(fetched == MODULES and built == {"QedRegistryClient"} and
                            set(relay.hits) == {"mapping", *archives} and len(relay.hits) == len(archives) + 1 and not relay.errors,
                            "lazy trial rebuilt or did not fetch exact dependencies")
                    verify_files(dependency, restored)
                    results["archive_downloads"] = len(archives)
                    results["archive_bytes"] = sum(size for _, size in archives.values())
                    results["mapping_bytes"] = mapping[1]
                    results["mapping_sha256"] = mapping[0]
                    results["verified_archives"] = {name: {"sha256": digest, "bytes": size}
                                                    for name, (digest, size) in sorted(archives.items())}
                    results["restored_modules_sha256"] = {p: value[0] for p, value in sorted(olean.items())}
                    results["restored_artifacts_sha256"] = {p: value[0] for p, value in sorted(restored.items())}
                    hits = list(relay.hits)
                    seconds, output = run([lake, "-v", "build"], client, env)
                    require(relay.hits == hits and not relay.errors and
                            not re.search(r"(Built|Fetched)\s+(QedRegistry\w+)", output),
                            "local warm repeat was not a cache hit")
                    verify_files(dependency, restored)
                    results["local_warm_rebuild_seconds"] = seconds
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-manifest", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--transport", required=True)
    parser.add_argument("--verification", required=True)
    parser.add_argument("--log-key-hex", required=True, help="Independently pinned public Ed25519 key, 32 bytes")
    parser.add_argument("--lean-root", required=True, type=Path)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--report", type=Path, help="Write a new JSON report file")
    args = parser.parse_args()
    for digest in (args.toolchain_manifest, args.manifest, args.transport, args.log_key_hex):
        require(hex_id(digest), "exact lowercase SHA-256 or key digest required")
    require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", args.verification),
            "exact verification UUID required")
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "qualification requires Linux amd64")
    openssl = shutil.which("openssl")
    require(openssl, "OpenSSL is required for independent Ed25519 verification")
    start = time.monotonic()
    admission, root, tools, files, olean, mapping, archives = qualify_evidence(
        https_get, args.toolchain_manifest, args.manifest, args.transport, args.verification, args.log_key_hex, openssl)
    evidence_seconds = time.monotonic() - start
    start = time.monotonic()
    toolchain_readback = verify_toolchain(args.lean_root, tools)
    toolchain_seconds = time.monotonic() - start
    _, revision = run([args.lean_root / "bin/lean", "--githash"], args.repo)
    require(revision.strip() == LEAN_REV, "installed Lean revision differs")
    metrics = measured_builds(https_get, args.repo.resolve(), args.lean_root.resolve(), root, files, olean, mapping, archives)
    report = json.dumps({"schema": "qed.registry-external-qualification/v1", "source": BASE_REV, "client": CLIENT_REV,
                         "admission": admission, "evidence_seconds": evidence_seconds, "toolchain_check_seconds": toolchain_seconds,
                         "toolchain_readback": toolchain_readback, "metrics": metrics}, indent=2)
    if args.report:
        with args.report.open("x", encoding="utf-8") as output:
            output.write(report + "\n")
    print(report)


if __name__ == "__main__":
    try:
        main()
    except (QualificationError, OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as exc:
        print(f"Qualification failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
