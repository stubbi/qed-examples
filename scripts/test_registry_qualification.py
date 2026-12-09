"""Offline tests for the bounded external stock Lake qualification."""
import http.client
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import registry_qualification as q


class ContractTest(unittest.TestCase):
    def test_installed_toolchain_part_is_independently_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bin").mkdir()
            for binary in ("lean", "lake"):
                (root / "bin" / binary).write_bytes(binary.encode())
            (root / "lib/lean").mkdir(parents=True)
            (root / "lib/lean/Init.olean").write_bytes(b"proof")
            tools = {"lean_sha256": q.sha(b"lean"), "lake_sha256": q.sha(b"lake"),
                     "modules":[{"module":"Init","parts":[{"kind":"olean","sha256":q.sha(b"proof")}]}]}
            self.assertEqual(q.verify_toolchain(root, tools), {"modules":1,"bytes":5})
            (root / "lib/lean/Init.olean").write_bytes(b"wrong")
            with self.assertRaises(q.QualificationError):
                q.verify_toolchain(root, tools)

    def test_mapping_is_bound_to_exact_archive_roster(self):
        raw = b'"2026-03-17"\n["1111111111111111","aaaaaaaaaaaaaaaa.ltar"]\n'
        transport = {
            "schema": "qed.lake-transport/v1",
            "package_version_sha256": "b" * 64,
            "mapping_sha256": q.sha(raw),
            "mapping_bytes": len(raw),
            "archives": [{"input_hash": "1" * 16, "lake_hash": "a" * 16,
                          "sha256": q.sha(b"archive"), "bytes": 7}],
        }
        self.assertEqual(q.mapping_roster(raw, transport, "b" * 64), {"a" * 16: (q.sha(b"archive"), 7)})
        for change in ("mapping_bytes", "mapping_sha256", "archives"):
            broken = dict(transport)
            broken[change] = [] if change == "archives" else 0
            with self.subTest(change=change), self.assertRaises(q.QualificationError):
                q.mapping_roster(raw, broken, "b" * 64)
        with self.assertRaises(q.QualificationError):
            q.mapping_roster(raw, transport, "c" * 64)

    def test_canonical_rejects_duplicate_json_keys_and_float(self):
        self.assertEqual(q.canonical({"b": 1, "a": "α"}), b'{"a":"\xce\xb1","b":1}')
        with self.assertRaises(q.QualificationError):
            q.decode(b'{"a":1,"a":2}')
        with self.assertRaises(q.QualificationError):
            q.canonical({"a": 1.2})

    def test_relay_serves_only_current_hash_bound_objects(self):
        mapping, archive = b"mapping", b"archive"
        root = "/api/v1/packages/" + "a"*64 + "/" + "b"*64
        data = {root + f"/lake/revisions/{q.PACKAGE}/{q.BASE_REV}.jsonl": mapping,
                root + f"/lake/artifacts/{q.PACKAGE}/{'f'*16}.art": archive}
        calls = []
        def fetch(path, cap):
            calls.append((path, cap))
            return data[path]
        with q.checked_relay(fetch, root, (q.sha(mapping), len(mapping)),
                             {"f"*16: (q.sha(archive), len(archive))}) as relay:
            conn = http.client.HTTPConnection("127.0.0.1", relay.port, timeout=5)
            for path, expected in [(f"/r/{q.PACKAGE}/{q.BASE_REV}.jsonl", mapping),
                                   (f"/a/{q.PACKAGE}/{'f'*16}.art", archive),
                                   (f"/a/{q.PACKAGE}/{'e'*16}.art", None)]:
                conn.request("GET", path)
                reply = conn.getresponse()
                self.assertEqual(reply.status, 200 if expected is not None else 404)
                if expected is not None:
                    self.assertEqual(reply.read(), expected)
                else:
                    reply.read()
            conn.close()
            self.assertEqual(len(calls), 2)
            self.assertEqual(relay.hits, ["mapping", "f"*16])
        def corrupt(path, cap):
            return b"corrupt"
        with q.checked_relay(corrupt, root, (q.sha(mapping), len(mapping)), {}) as relay:
            conn = http.client.HTTPConnection("127.0.0.1", relay.port, timeout=5)
            conn.request("GET", f"/r/{q.PACKAGE}/{q.BASE_REV}.jsonl")
            response = conn.getresponse()
            self.assertEqual(response.status, 502)
            response.read()
            conn.close()
            self.assertFalse(relay.hits)

    def test_log_inclusion_checks_signature_and_exact_public_target(self):
        import base64
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)
        a = "a"*64
        entry = {"seq": 12, "prev": "c"*64, "attestation_sha256": a,
                 "verification_id": "abcd", "result": "pass", "fixture": False}
        entry["entry_sha256"] = q.sha(q.canonical({k: entry[k] for k in
                                                   ("seq", "prev", "attestation_sha256")}))
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(t/"key")], check=True)
            public = subprocess.check_output([openssl, "pkey", "-in", str(t/"key"), "-pubout", "-outform", "DER"])[-32:]
            message = f"qed-log-head/v1\n12\n{entry['entry_sha256']}"
            (t/"message").write_text(message)
            sig = subprocess.check_output([openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(t/"key"), "-in", str(t/"message")])
            head = {"seq":12, "head":entry["entry_sha256"], "key_id":"ed25519:"+q.sha(public)[:16],
                    "signed_message":message, "signature_base64":base64.b64encode(sig).decode()}
            q.verify_head(head, public.hex(), openssl)
            q.verify_chain(lambda _: {"entries":[entry]}, entry["prev"], 12, head, a,
                           entry["entry_sha256"], "abcd")
            with self.assertRaises(q.QualificationError):
                q.verify_head(dict(head, signature_base64="A"*88), public.hex(), openssl)
            with self.assertRaises(q.QualificationError):
                q.verify_chain(lambda _: {"entries":[dict(entry,result="private")]}, entry["prev"],
                               12, head, a, entry["entry_sha256"], "abcd")


def isolated_step(name, idx, image, kind, counts, outputs=None):
    readback = {
        "schema": "qed.strict-dependency-job-readback/v1",
        "submitted_job_spec_sha256": "1"*64, "admitted_job_spec_sha256": "1"*64,
        "final_job_spec_sha256": "1"*64, "pod_spec_sha256": "2"*64,
        "pod_labels_sha256": "2"*64, "job_uid_sha256": "3"*64,
        "pod_uid_sha256": "4"*64, "terminal_status_sha256": "5"*64,
        "image": image, "image_id": "docker-pullable://" + image,
        "exit_code": 0, "signal": None,
    }
    timing = {"attempts": [{"job_elapsed_ms": 10, "job_exit_code": 0, "job_signal": None,
                            "job_timed_out": False, "pod_timing": {"strict_dependency_readback": readback}}]}
    return {"name": name, "idx": idx, "kind": kind, "command": ["fixture"],
            "image": image, "counts": counts, "verdict": "ok", "exit_code": 0, "signal": None,
            "sandbox": "job:gvisor-qed", "outputs": {"kubernetes_timing": timing, **(outputs or {})}}


class EvidenceTest(unittest.TestCase):
    def test_full_exact_signed_admission(self):
        self.qualify_fixture()

    def test_missing_or_inconsistent_measured_evidence_is_refused(self):
        def missing_readback(steps, coverage, claim):
            step = next(s for s in steps if s["name"] == "observe:registry-package:lean4lean")
            step["outputs"].pop("kubernetes_timing")

        def advisory_fault(steps, coverage, claim):
            next(s for s in steps if s["name"] == "kernel:nanoda-4.36")["verdict"] = "fault"

        def wrong_export(steps, coverage, claim):
            next(s for s in steps if s["name"] == "kernel:con-ron-4.36")["outputs"]["export_sha256"] = "f"*64

        def incomplete_export(steps, coverage, claim):
            next(s for s in steps if s["name"] == "kernel:lean-default-4.36")["outputs"]["left_out"] = 1

        def observer_spelling(steps, coverage, claim):
            coverage["views"][4]["observer"] = "lean4lean"

        def wrong_view_step(steps, coverage, claim):
            coverage["views"][0]["step"] -= 1

        def wrong_observer_order(steps, coverage, claim):
            left = next(i for i,s in enumerate(steps) if s["name"] == "observe:registry-package:lean")
            right = next(i for i,s in enumerate(steps) if s["name"] == "kernel:con-ron-4.36")
            steps[left], steps[right] = steps[right], steps[left]

            for i, step in enumerate(steps):
                step["idx"] = i
            for view in coverage["views"]:
                label = "lean4lean" if view["observer"] == "lean4_lean" else "lean"
                view["step"] = next(s["idx"] for s in steps if s["name"] == f"observe:registry-package:{label}")

        def incorrect_claim(steps, coverage, claim):
            claim["kernels"].pop("kernel:nanoda-4.36")

        def wrong_image(steps, coverage, claim):
            step = next(s for s in steps if s["name"] == "build:registry-project")
            step["outputs"]["kubernetes_timing"]["attempts"][0]["pod_timing"]["strict_dependency_readback"]["image_id"] = "sha256:" + "f"*64

        def missing_binary_sha(steps, coverage, claim):
            next(s for s in steps if s["name"] == "kernel:lean4lean-4.33.1")["outputs"].pop("binary_sha256")

        def incomplete_terminal_readback(steps, coverage, claim):
            step = next(s for s in steps if s["name"] == "measure:registry-lake-file-hashes")
            step["outputs"]["kubernetes_timing"]["attempts"][0]["job_timed_out"] = None

        def missing_early_attempt(steps, coverage, claim):
            step = next(s for s in steps if s["name"] == "kernel:lean-4.33.1")
            step["outputs"]["kubernetes_timing"]["attempts"].insert(0, {"job_elapsed_ms": 7})

        def wrong_view_path(steps, coverage, claim):
            coverage["views"][0]["file"]["path"] = "registry-capture/evidence/lean-1.json"

        def wrong_observer_modules(steps, coverage, claim):
            step = next(s for s in steps if s["name"] == "observe:registry-package:lean")
            step["outputs"]["modules"] = ["QedRegistryBase"]

        def mismatched_axioms(steps, coverage, claim):
            coverage["axioms"]["export_sha256"] = "6"*64

        for change in (missing_readback, advisory_fault, wrong_export, incomplete_export,
                       observer_spelling, wrong_view_step, wrong_observer_order, incorrect_claim,
                       wrong_image, missing_binary_sha, incomplete_terminal_readback, missing_early_attempt,
                       wrong_view_path, wrong_observer_modules, mismatched_axioms):
            with self.subTest(change=change.__name__), self.assertRaises(q.QualificationError):
                self.qualify_fixture(change)

    def qualify_fixture(self, change=None):
        import base64
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)
        toolchain = {"schema": "qed.lean-toolchain/v1", "release": q.RELEASE,
                     "platform": q.PLATFORM, "distribution_sha256": q.DISTRIBUTION,
                     "lean_sha256": "a"*64, "lake_sha256": "b"*64, "modules": []}
        tc = q.sha(q.canonical(toolchain))
        build_profile = {"schema":"qed.registry-build-profile/v1", "recipe":"pure-lean-toml-offline-v1",
                         "verifier_image_sha256":"a"*64, "release":q.RELEASE}
        build = {"schema": "qed.package-build/v2", "repository": q.REPO, "commit": q.BASE_REV,
                 "subdirectory": q.SUBDIR, "package": q.PACKAGE, "toolchain_manifest_sha256": tc,
                 "platform": q.PLATFORM, "dependency_edges": [], "declared_inputs": [],
                 "source_tree_sha256": "d"*64, "build_profile_sha256": q.sha(q.canonical(build_profile))}
        names = sorted(q.MODULES)
        files = [{"path": "lake-manifest.json", "role": "source", "sha256": "a"*64, "size": 16}]
        modules = []
        for name in names:
            path = f".lake/build/lib/lean/{name}.olean"
            files.append({"path": path, "role": "module", "sha256": "b"*64, "size": 7, "lake_hash":"a"*16})
            files.append({"path": f".lake/build/lib/lean/{name}.ilean", "role": "lake",
                          "sha256": "c"*64, "size": 3, "lake_hash":"b"*16})
            files.append({"path": f".lake/build/ir/{name}.c", "role": "lake",
                          "sha256": "d"*64, "size": 5, "lake_hash":"c"*16})
            modules.append({"identity": {"module": name, "toolchain_manifest_sha256": tc},
                            "parts": [{"kind": "olean", "path": path, "sha256": "b"*64}]})
        manifest = {"schema": "qed.package-version/v2", "build": build, "build_key": q.sha(q.canonical(build)),
                    "mount_layout": {"version": "registry-v1"}, "files": files, "modules": modules}
        md = q.sha(q.canonical(manifest))
        mapping = b'"2026-03-17"\n' + b"".join(q.canonical([str(i)*16, str(i+4)*16 + ".ltar"]) + b"\n"
                                              for i in range(1, 4))
        transport = {"schema": "qed.lake-transport/v1", "package_version_sha256": md,
                     "mapping_sha256": q.sha(mapping), "mapping_bytes": len(mapping),
                     "archives": [{"input_hash":str(i)*16, "lake_hash":str(i+4)*16,
                                   "sha256":"c"*64, "bytes":7} for i in range(1, 4)]}
        td = q.sha(q.canonical(transport))
        image = "ghcr.io/stubbi/qed-verify@sha256:" + "a"*64
        export_digest = "7"*64
        steps = [
            isolated_step("build:registry-project", 0, image, "build", True, {
                "registry_build_key": manifest["build_key"], "registry_source_tree_sha256": build["source_tree_sha256"],
                "registry_source_lock_sha256": "a"*64, "registry_override_sha256": None,
                "registry_closure_sha256": "4"*64}),
            isolated_step("check:modules", 1, image, "analyze", True, {
                "root_imports": names, "root_olean_sha256": "e"*64, "root_olean_bytes": 7}),
            isolated_step("export:project", 2, image, "export", True),
            {"name": "analyze", "idx": 3, "kind": "analyze", "image": image, "sandbox": "trusted",
             "counts": True, "verdict": "ok", "exit_code": 0, "signal": None,
             "outputs": {"project_export_sha256": export_digest}},
        ]
        for name in sorted(q.KERNELS | q.ADVISORY):
            fresh = name in q.KERNELS
            outputs = {"binary_sha256": "8"*64, "input": "fresh" if fresh else "export"}
            if not fresh:
                outputs["export_sha256"] = export_digest
            step = isolated_step(name, len(steps), image, "kernel", fresh, outputs)
            if fresh:
                step["command"] += ["--fresh", "QedRoot"]
            steps.append(step)
        views = []
        for observer, label in (("lean", "lean"), ("lean4_lean", "lean4lean")):
            idx = len(steps)
            steps.append(isolated_step(f"observe:registry-package:{label}", idx, image, "analyze", False,
                                       {"binary_sha256":"8"*64, "modules":names}))
            for i, name in enumerate(names + ["QedRoot"]):
                views.append({"observer":observer, "target":name, "mode":"fresh" if name == "QedRoot" else "module",
                              "step":idx, "file":{"sha256":"a"*64, "bytes":9,
                                                 "path":f"registry-capture/evidence/{label}-{i}.json"}})
        steps.append(isolated_step("measure:registry-lake-file-hashes", len(steps), image, "analyze", False))
        by_path = {row["path"]: row for row in files}
        readback = {"schema":"qed.lake-archive-readback/v1", "records":[]}
        for name, archive in zip(names, transport["archives"]):
            paths = [f".lake/build/ir/{name}.c", f".lake/build/lib/lean/{name}.ilean",
                     f".lake/build/lib/lean/{name}.olean"]
            trace = {"schemaVersion":"2025-09-10", "depHash":archive["input_hash"],
                     "outputs":{"m":False,"o":["a"*16+".olean"], "i":"b"*16+".ilean","c":"c"*16+".c"}}
            readback["records"].append({"module":name, "input_hash":archive["input_hash"],
                     "lake_hash":archive["lake_hash"], "archive_sha256":archive["sha256"],
                     "archive_bytes":archive["bytes"], "trace_json":q.canonical(trace).decode(),
                     "files":[{"path":p,"bytes":by_path[p]["size"],"sha256":by_path[p]["sha256"]} for p in paths]})
        q.validate_archive_readback(readback, transport, by_path)
        broken = json.loads(json.dumps(readback))
        broken["records"][0]["files"][0]["sha256"] = "f"*64
        with self.assertRaises(q.QualificationError):
            q.validate_archive_readback(broken, transport, by_path)
        steps.append(isolated_step("measure:registry-lake-archive-readback", len(steps), image, "analyze", False,
                     {"binary_sha256": "9"*64, "archive_readback_sha256":q.sha(q.canonical(readback))}))
        coverage = {"schema":"qed.registry-package-coverage/v2", "image":image, "archive_readback":readback,
                    "root_olean_sha256": "e"*64, "root_olean_bytes": 7, "package_manifest_sha256":md,
                    "lake_transport_sha256":td, "build_key":manifest["build_key"], "source_lock_sha256":"a"*64,
                    "toolchain_manifest_sha256":tc, "build_profile_sha256":build["build_profile_sha256"], "run_id":"run",
                    "axioms":{"export_sha256":export_digest, "modules":[{"module":name,"declarations":[]} for name in names]},
                    "views":views}
        claim = {"result":"pass","conditional":False,"kernels":{name:"ok" for name in q.KERNELS | q.ADVISORY}}
        if change:
            change(steps, coverage, claim)
        coverage["preceding_step_sha256"] = [q.sha(q.canonical(step)) for step in steps]
        coverage_raw = q.canonical(coverage)
        cd = q.sha(coverage_raw)
        steps.append({"name":"capture:registry-package","idx":len(steps),"kind":"analyze","image":image,
                      "counts":False,"verdict":"ok","exit_code":0,"signal":None,"sandbox":"trusted",
                      "outputs":{"package_manifest_sha256":md,"lake_transport_sha256":td,
                                 "coverage_sha256":cd,"coverage_bytes":len(coverage_raw)}})
        steps.append({"name":"seal","idx":len(steps),"kind":"seal","image":image,"counts":True,
                      "verdict":"ok","exit_code":0,"signal":None,"sandbox":"trusted","outputs":{}})
        att = {"schema":"qed.attestation/v3","steps":steps,
               "run":{"run_id":"run","runner":"qed","operated_by":"qed","finished_at":"2026-12-09T00:00:00Z"},
               "claim":claim,
               "subject":{"kind":"project","repo":"https://"+q.REPO,"commit":q.BASE_REV,"path":q.SUBDIR,
                          "toolchain_file":q.RELEASE,"manifest_sha256":"a"*64},
               "environment":{"toolchain":q.RELEASE,"lean_githash":q.LEAN_REV,"packages":{},
                              "kernel_profile":"v4.33-fresh+v4.36-advisory","images":{"verify":image}}}
        ad = q.sha(q.canonical(att))
        att["attestation_sha256"] = ad
        vid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        entry = {"seq":123, "prev":"a"*64,"attestation_sha256":ad}
        eh = q.sha(q.canonical(entry))
        entry.update(entry_sha256=eh, verification_id=vid, result="pass", fixture=False)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(t/"key")], check=True)
            public = subprocess.check_output([openssl,"pkey","-in",str(t/"key"),"-pubout","-outform","DER"])[-32:]
            message = f"qed-log-head/v1\n123\n{eh}"
            (t/"message").write_text(message)
            sig = subprocess.check_output([openssl,"pkeyutl","-sign","-rawin","-inkey",str(t/"key"),"-in",str(t/"message")])
            head = {"seq":123,"head":eh,"key_id":"ed25519:"+q.sha(public)[:16],
                    "signed_message":message,"signature_base64":base64.b64encode(sig).decode()}
        record = {"id":vid,"result":"pass","sealed":True,"fixture":False,"attestation_sha256":ad,
                  "attestation":att,"head":head,"log":{"seq":123,"entry_sha256":eh,"prev":entry["prev"]},
                  "steps":[{"seconds":1.25}]}  # API convenience fields can contain fractional time.
        admission = {"manifest_sha256":md,"transport_sha256":td,"verification_id":vid,"status":"verified",
                     "signing_key_sha256":q.sha(public),"run_id":"run","attestation_sha256":ad,
                     "coverage_sha256":cd,"build_key":manifest["build_key"],
                     "signed_head_seq":123,"signed_head_sha256":eh,"log_entry_seq":123,"log_entry_sha256":eh,
                     "finished_at":att["run"]["finished_at"]}
        root = f"/api/v1/packages/{md}/{td}"
        objects = {root+"/objects/manifest":q.canonical(manifest), root+"/objects/transport":q.canonical(transport),
                   root+"/objects/toolchain_manifest":q.canonical(toolchain), root+"/objects/build_profile":q.canonical(build_profile), root+"/objects/coverage":coverage_raw,
                   f"{root}/lake/revisions/{q.PACKAGE}/{q.BASE_REV}.jsonl":mapping}
        def fetch(path, cap):
            route = path.split("?")[0]
            if route == "/api/v1/packages/resolve":
                return q.canonical({"admissions":[admission],"has_more":False})
            if route == f"/api/v1/verifications/{vid}":
                return json.dumps(record).encode()
            if route == "/api/v1/log/entries":
                return q.canonical({"entries":[entry]})
            return objects[route]
        verified = q.qualify_evidence(fetch, tc, md, td, vid, public.hex(), openssl)
        if change:
            return
        self.assertEqual(verified[0], admission)
        self.assertEqual(len(verified[-1]), 3)
        objects[root+"/objects/transport"] = b"{}"
        with self.assertRaises(q.QualificationError):
            q.qualify_evidence(fetch, tc, md, td, vid, public.hex(), openssl)


@unittest.skipUnless(os.environ.get("QED_NATIVE_LEAN_ROOT"), "set QED_NATIVE_LEAN_ROOT to test actual stock Lake")
class NativeLakeTest(unittest.TestCase):
    def test_stock_lake_consumes_bound_archives(self):
        # A local producer using the exact public base source and stock Lake. Its
        # bytes stand in for the HTTP service only; this is not QED verification.
        repo = Path(__file__).resolve().parents[1]
        lean_root = Path(os.environ["QED_NATIVE_LEAN_ROOT"]).resolve()
        with tempfile.TemporaryDirectory(prefix="qed-qualification-fixture-") as tmp:
            root = Path(tmp)
            producer = root / "producer"
            producer.mkdir()
            _, listing = q.run(["git", "ls-tree", "-r", "--name-only", q.BASE_REV, q.SUBDIR], repo)
            for name in listing.splitlines():
                (producer / name.split("/", 1)[1]).write_bytes(
                    subprocess.check_output(["git", "show", f"{q.BASE_REV}:{name}"], cwd=repo, timeout=10))
            config = root / "empty.toml"
            config.write_text("")
            env = q.lake_env(root, lean_root, config)
            mapping_path = root / "mapping.jsonl"
            _, log = q.run([lean_root / "bin/lake", "--file=lakefile.toml", "--no-cache",
                            "-v", "build", "-o", mapping_path], producer, env)
            print("Local sample producer log:\n" + log)
            mapping = mapping_path.read_bytes()
            paths = {}
            for line in mapping.splitlines()[1:]:
                _, name = json.loads(line)
                paths[name[:-5]] = root / "cache/artifacts" / name
            archives = {key: (q.sha(path.read_bytes()), path.stat().st_size) for key, path in paths.items()}
            by_path, olean = {}, {}
            for child in producer.rglob("*"):
                if child.is_file() and ".lake" not in child.relative_to(producer).parts:
                    path = child.relative_to(producer).as_posix()
                    by_path[path] = {"role": "source", "sha256": q.sha(child.read_bytes()), "size": child.stat().st_size}
            for name in q.MODULES:
                path = f".lake/build/lib/lean/{name}.olean"
                child = producer / path
                olean[path] = (q.sha(child.read_bytes()), child.stat().st_size)
                for part in (path, f".lake/build/lib/lean/{name}.ilean", f".lake/build/ir/{name}.c"):
                    child = producer / part
                    by_path[part] = {"role":"module" if part == path else "lake", "sha256":q.sha(child.read_bytes()),
                                     "size":child.stat().st_size}
            api_root = "/api/v1/packages/" + "a"*64 + "/" + "b"*64
            def fetch(path, cap):
                if path == f"{api_root}/lake/revisions/{q.PACKAGE}/{q.BASE_REV}.jsonl":
                    return mapping
                self.assertTrue(path.startswith(f"{api_root}/lake/artifacts/{q.PACKAGE}/"))
                return paths[path.rsplit("/", 1)[1][:-4]].read_bytes()
            metrics = q.measured_builds(fetch, repo, lean_root, api_root, by_path, olean,
                                        (q.sha(mapping), len(mapping)), archives)
            self.assertEqual(metrics["archive_downloads"], 3)
            self.assertEqual(metrics["restored_modules_sha256"], {p: d for p, (d, _) in olean.items()})
            print("Local native qualification metrics: " + json.dumps(metrics, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
