import copy
import unittest
from unittest.mock import patch

from registry_graph_trial import BASE, ALT, MID, FINAL_REV, ORIGINAL_FINAL_REV
from registry_qualification import QualificationError
from registry_graph_evidence import (
    expected_lineage,
    validate_lineage,
    validate_normalized_view,
    validate_source_tree,
    validate_coordinates,
    qualify_graph_package,
    recheck_exact_current,
    expected_final_lineage,
)
from registry_final_worker import validate_final_steps
import registry_qualification as q


def base_admission():
    return {
        "build_key": "1" * 64,
        "manifest_sha256": "2" * 64,
        "transport_sha256": "3" * 64,
        "verification_id": "11111111-1111-4111-8111-111111111111",
        "attestation_sha256": "4" * 64,
        "log_entry_seq": 10,
        "log_entry_sha256": "5" * 64,
        "signed_head_seq": 11,
        "signed_head_sha256": "6" * 64,
        "signing_key_sha256": "7" * 64,
        "build_profile_sha256": "8" * 64,
    }


def selected_base():
    d = base_admission()
    d.pop("build_profile_sha256")
    return {
        "pin": {
            "name": BASE.package,
            "scope": "",
            "repository": "github.com/stubbi/qed-examples",
            "commit": BASE.revision,
            "subdirectory": BASE.directory,
            "input_revision": BASE.revision,
            "inherited": False,
        },
        **d,
    }


def dependent():
    parent = {"log_entry_seq": 20, "build_profile_sha256": "8" * 64}
    child = selected_base()
    build = {
        "source_tree_sha256": "9" * 64,
        "toolchain_manifest_sha256": "a" * 64,
        "dependency_edges": [
            {
                "name": BASE.package,
                "build_key": child["build_key"],
                "manifest_sha256": child["manifest_sha256"],
                "role": "lean",
                "options": {},
            }
        ],
    }
    coverage = {
        "schema": "qed.registry-package-coverage/v3",
        "root_olean_sha256": "b" * 64,
        "dependent": {
            "dependencies": [child],
            "closure_sha256": "c" * 64,
            "override_sha256": "d" * 64,
            "own_modules": sorted(MID.own_modules),
            "replay_modules": sorted((*BASE.own_modules, *MID.own_modules)),
            "roots": [
                {"kind": "toolchain", "manifest_sha256": "a" * 64},
                {"kind": "local", "source_tree_sha256": "9" * 64},
                {"kind": "dependency", "manifest_sha256": "2" * 64},
                {"kind": "synthetic", "olean_sha256": "b" * 64},
            ],
        },
    }
    outputs = {
        "registry_dependencies": [copy.deepcopy(child)],
        "registry_closure_sha256": "c" * 64,
        "registry_override_sha256": "d" * 64,
        "registry_dependency": {
            k: child[k]
            for k in (
                "manifest_sha256",
                "transport_sha256",
                "verification_id",
                "attestation_sha256",
                "signed_head_seq",
                "signed_head_sha256",
            )
        },
    }
    return parent, {"build": build}, coverage, outputs, {BASE.package: base_admission()}


class LineageContract(unittest.TestCase):
    def test_exact_child_lineage_binds_same_current_signed_admission(self):
        args = dependent()
        self.assertEqual(expected_lineage(MID, args[-1]), [selected_base()])
        self.assertTrue(validate_lineage(MID, *args))

    def test_dependent_rejects_changed_child_order_profile_and_coverage(self):
        for label in (
            "admission",
            "build",
            "coverage",
            "override",
            "root",
            "modules",
            "profile",
            "chronology",
        ):
            with self.subTest(label=label):
                p, m, c, o, prior = copy.deepcopy(dependent())
                if label == "admission":
                    prior[BASE.package]["attestation_sha256"] = "e" * 64
                elif label == "build":
                    m["build"]["dependency_edges"] = []
                elif label == "coverage":
                    c["dependent"]["dependencies"] = []
                elif label == "override":
                    o["registry_override_sha256"] = None
                elif label == "root":
                    c["dependent"]["roots"].reverse()
                elif label == "modules":
                    c["dependent"]["replay_modules"] = list(MID.own_modules)
                elif label == "profile":
                    prior[BASE.package]["build_profile_sha256"] = "f" * 64
                else:
                    p["log_entry_seq"] = 9
                with self.assertRaises(QualificationError):
                    validate_lineage(MID, p, m, c, o, prior)

    def test_dependent_coverage_distinguishes_own_observer_and_full_replay_rosters(
        self,
    ):
        own, replay = (
            sorted(MID.own_modules),
            sorted((*BASE.own_modules, *MID.own_modules)),
        )
        export, root = "a" * 64, "b" * 64
        coverage = {
            "root_olean_sha256": root,
            "root_olean_bytes": 8,
            "axioms": {
                "export_sha256": export,
                "modules": [{"module": m} for m in replay],
            },
            "views": [],
            "archive_readback": {},
        }
        by_name = {
            "check:modules": {
                "outputs": {
                    "root_imports": replay,
                    "root_olean_sha256": root,
                    "root_olean_bytes": 8,
                }
            },
            "analyze": {"outputs": {"project_export_sha256": export}},
            "measure:registry-lake-archive-readback": {
                "outputs": {
                    "binary_sha256": "c" * 64,
                    "archive_readback_sha256": q.sha(q.canonical({})),
                }
            },
        }
        for name in q.KERNELS | q.ADVISORY:
            fresh = name in q.KERNELS
            by_name[name] = {
                "command": ["--fresh", "QedRoot"] if fresh else ["fixture"],
                "outputs": {
                    "input": "fresh" if fresh else "export",
                    "binary_sha256": "d" * 64,
                    "export_sha256": export,
                },
            }
        for j, (observer, label) in enumerate(q.OBSERVERS.items()):
            by_name[f"observe:registry-package:{label}"] = {
                "idx": j,
                "outputs": {"modules": own, "binary_sha256": "e" * 64},
            }
            for i, target in enumerate(own + ["QedRoot"]):
                coverage["views"].append(
                    {
                        "observer": observer,
                        "target": target,
                        "mode": "fresh" if target == "QedRoot" else "module",
                        "step": j,
                        "file": {
                            "path": f"registry-capture/evidence/{label}-{i}.json",
                            "bytes": 5,
                            "sha256": "f" * 64,
                        },
                    }
                )
        q.validate_coverage_profile(
            coverage, by_name, own_modules=set(own), replay_modules=set(replay)
        )
        bad = copy.deepcopy(coverage)
        bad["axioms"]["modules"] = [{"module": m} for m in own]
        with self.assertRaises(QualificationError):
            q.validate_coverage_profile(
                bad, by_name, own_modules=set(own), replay_modules=set(replay)
            )

    def test_normalized_dependent_view_binds_ordered_import_parts(self):
        child_id = "2" * 64
        child = {
            "modules": [
                {
                    "identity": {"module": "QedRegistryBase"},
                    "parts": [
                        {
                            "kind": "olean",
                            "path": ".lake/build/lib/lean/QedRegistryBase.olean",
                            "sha256": "a" * 64,
                        }
                    ],
                }
            ]
        }
        local = {
            "identity": {
                "module": "QedRegistryClient",
                "toolchain_manifest_sha256": "c" * 64,
            },
            "parts": [
                {
                    "kind": "olean",
                    "path": ".lake/build/lib/lean/QedRegistryClient.olean",
                    "sha256": "b" * 64,
                }
            ],
            "imports": [
                {
                    "module": "QedRegistryBase",
                    "origin": {"kind": "package", "manifest_sha256": child_id},
                    "mode": "lean4331-a0-e1-m0",
                    "parts": [{"kind": "olean", "sha256": "a" * 64}],
                }
            ],
        }
        imported_region = {
            "bytes": 9,
            "root_index": 2,
            "path": "QedRegistryBase.olean",
            "part": "olean",
        }
        own_region = {
            "bytes": 7,
            "root_index": 1,
            "path": "QedRegistryClient.olean",
            "part": "olean",
        }
        view = {
            "schema": "qed.ordinary-package-import-view/v2",
            "mode": "module",
            "target": "QedRegistryClient",
            "toolchain_manifest_sha256": "c" * 64,
            "lean_githash": q.LEAN_REV,
            "trust_level": 0,
            "roots": [
                {"kind": "toolchain"},
                {"kind": "local"},
                {"kind": "package", "manifest_sha256": child_id},
            ],
            "toolchain_root_index": 0,
            "effective_search_order": [0, 1, 2, 0],
            "ordinary_names_disjoint": True,
            "ordinary_selected_constants_match": True,
            "direct_imports": [
                {
                    "module": "QedRegistryBase",
                    "import_all": False,
                    "is_exported": True,
                    "is_meta": False,
                }
            ],
            "modules": [
                {
                    "module": "QedRegistryBase",
                    "oleans": [imported_region],
                    "ir_parts": [],
                }
            ],
            "parts": [
                {"region": own_region, "sha256": "b" * 64},
                {"region": imported_region, "sha256": "a" * 64},
            ],
            "target_loaded_oleans": [own_region],
        }
        child["files"] = [
            {
                "path": child["modules"][0]["parts"][0]["path"],
                "size": 9,
                "sha256": "a" * 64,
            }
        ]
        manifest = {
            "modules": [local],
            "files": [
                {"path": local["parts"][0]["path"], "size": 7, "sha256": "b" * 64}
            ],
        }
        prior = {BASE.package: (base_admission(), child)}
        self.assertTrue(
            validate_normalized_view(view, local, MID, manifest, {"modules": []}, prior)
        )
        bad = copy.deepcopy(view)
        bad["modules"][0]["oleans"][0]["bytes"] = 10
        bad["parts"][1]["region"]["bytes"] = 10
        with self.assertRaises(QualificationError):
            validate_normalized_view(bad, local, MID, manifest, {"modules": []}, prior)
        for field in (
            "roots",
            "effective_search_order",
            "direct_imports",
            "parts",
            "target_loaded_oleans",
        ):
            bad = copy.deepcopy(view)
            bad[field] = []
            with self.subTest(field=field), self.assertRaises(QualificationError):
                validate_normalized_view(
                    bad, local, MID, manifest, {"modules": []}, prior
                )

    def test_leaf_never_accepts_nonempty_dependency_claim(self):
        p, m, c, o, prior = dependent()
        with self.assertRaises(QualificationError):
            validate_lineage(ALT, p, m, c, o, prior)
        m["build"]["dependency_edges"] = []
        c = {"schema": "qed.registry-package-coverage/v2"}
        o = {"registry_closure_sha256": "c" * 64, "registry_override_sha256": None}
        self.assertTrue(validate_lineage(ALT, p, m, c, o, {}))

    def test_source_tree_binds_exact_flat_file_roster(self):
        files = {
            "A.lean": {"role": "source", "size": 4, "sha256": "1" * 64},
            "B.olean": {"role": "module", "size": 8, "sha256": "2" * 64},
        }
        descriptor = {
            "schema": "qed.source-tree/v1",
            "entries": [
                {
                    "kind": "file",
                    "path": "A.lean",
                    "mode": 420,
                    "bytes": 4,
                    "sha256": "1" * 64,
                }
            ],
        }
        self.assertEqual(
            validate_source_tree(descriptor, files), {"A.lean": ("1" * 64, 4)}
        )
        for k, v in (
            ("path", "B.olean"),
            ("sha256", "2" * 64),
            ("mode", 493),
            ("bytes", 5),
        ):
            bad = copy.deepcopy(descriptor)
            bad["entries"][0][k] = v
            with self.subTest(field=k), self.assertRaises(QualificationError):
                validate_source_tree(bad, files)

    def test_only_three_exact_admission_coordinates(self):
        good = {
            f.package: {
                "manifest_sha256": str(i) * 64,
                "transport_sha256": str(i + 3) * 64,
                "verification_id": str(i) * 8 + "-1111-4111-8111-111111111111",
            }
            for i, f in enumerate((BASE, ALT, MID), 1)
        }
        self.assertEqual(validate_coordinates(good), good)
        for change in (
            "missing",
            "extra",
            "bad-uuid",
            "bad-digest",
            "extra-field",
            "duplicate",
        ):
            bad = copy.deepcopy(good)
            if change == "missing":
                del bad[ALT.package]
            elif change == "extra":
                bad["extra"] = bad[ALT.package]
            elif change == "bad-uuid":
                bad[MID.package]["verification_id"] = "latest"
            elif change == "bad-digest":
                bad[MID.package]["manifest_sha256"] = "F" * 64
            elif change == "duplicate":
                bad[MID.package] = bad[BASE.package]
            else:
                bad[MID.package]["build_profile_sha256"] = "2" * 64
            with self.subTest(change=change), self.assertRaises(QualificationError):
                validate_coordinates(bad)

    def test_object_readback_checks_exact_view_and_root_bytes(self):
        data = b"ordinary fixture view"
        root_data = b"ordinary fixture root"
        raw_source = b"theorem fixture : True := trivial"
        source = {
            "Fixture.lean": {
                "role": "source",
                "sha256": q.sha(raw_source),
                "size": len(raw_source),
            }
        }
        for module in MID.used_modules:
            for path in (
                f".lake/build/ir/{module}.c",
                f".lake/build/lib/lean/{module}.ilean",
                f".lake/build/lib/lean/{module}.olean",
            ):
                source[path] = {
                    "role": "compiled",
                    "sha256": q.sha(data),
                    "size": len(data),
                }
        tree = q.canonical(
            {
                "schema": "qed.source-tree/v1",
                "entries": [
                    {
                        "kind": "file",
                        "path": "Fixture.lean",
                        "mode": 420,
                        "bytes": len(raw_source),
                        "sha256": q.sha(raw_source),
                    }
                ],
            }
        )
        parent, manifest, coverage, outputs, prior_admissions = dependent()
        parent.update(base_admission(), log_entry_seq=20)
        manifest["build"]["source_tree_sha256"] = q.sha(tree)
        manifest["modules"] = []
        coverage["dependent"]["roots"][1]["source_tree_sha256"] = q.sha(tree)
        coverage["source_lock_sha256"] = "d" * 64
        coverage["views"] = [
            {
                "observer": "lean4_lean",
                "target": "QedRoot",
                "file": {"bytes": len(data), "sha256": q.sha(data)},
            }
        ]
        coverage["root_olean_bytes"] = len(root_data)
        coverage["root_olean_sha256"] = q.sha(root_data)
        coverage["dependent"]["roots"][-1]["olean_sha256"] = q.sha(root_data)
        image = "ghcr.io/stubbi/qed-verify@sha256:" + "a" * 64
        fetch_step = {
            "kind": "fetch",
            "image": image,
            "sandbox": "job:gvisor-qed",
            "exit_code": 0,
            "signal": None,
            "counts": True,
            "verdict": "ok",
            "outputs": {
                "commit": MID.revision,
                "path": MID.directory,
                "lean_toolchain": q.RELEASE,
                "manifest_sha256": coverage["source_lock_sha256"],
            },
        }
        coordinate = {
            k: parent[k]
            for k in ("manifest_sha256", "transport_sha256", "verification_id")
        }
        prior = {BASE.package: (prior_admissions[BASE.package], {})}
        path = (
            "/api/v1/packages/"
            + parent["manifest_sha256"]
            + "/"
            + parent["transport_sha256"]
        )

        def verified(*a, **kw):
            self.assertEqual(
                kw["source_identity"],
                (q.REPO, MID.revision, MID.directory, MID.package),
            )
            self.assertEqual(
                kw["dependency_edges"], manifest["build"]["dependency_edges"]
            )
            self.assertEqual(
                kw["replay_modules"], set((*BASE.own_modules, *MID.own_modules))
            )
            kw["lineage_check"](
                parent,
                manifest,
                coverage,
                outputs,
                {
                    "fetch:source": fetch_step,
                    "build:registry-project": {"image": image},
                    "check:modules": {
                        "command": [
                            "/opt/qed-export/v4.33.1/bin/qed-modcheck",
                            "--root",
                            "/work/root/QedRoot.olean",
                            *sorted((*BASE.own_modules, *MID.own_modules)),
                        ]
                    },
                    "seal": {**fetch_step, "kind": "seal", "sandbox": "trusted"},
                },
            )
            return parent, path, {}, source, {}, (), {}, coverage, manifest

        def fetch(url, cap):
            if url == path + "/objects/source_tree":
                return tree
            query = f"?verification_id={parent['verification_id']}&attestation_sha256={parent['attestation_sha256']}"
            if (
                url
                == path
                + "/objects/coverage_view"
                + query
                + "&observer=lean4lean&target=QedRoot"
            ):
                self.assertEqual(cap, len(data))
                return data
            if url == path + "/objects/synthetic_root" + query:
                self.assertEqual(cap, len(root_data))
                return root_data
            self.fail("unexpected object path")

        with patch.object(q, "qualify_exact_evidence", side_effect=verified):
            _, _, _, delivery = qualify_graph_package(
                fetch, MID, coordinate, "a" * 64, "8" * 64, "7" * 64, "openssl", prior
            )
            self.assertEqual(
                delivery.sources, {"Fixture.lean": (q.sha(raw_source), len(raw_source))}
            )
            self.assertEqual(len(delivery.restored), 3)
            with self.assertRaises(QualificationError):
                qualify_graph_package(
                    lambda url, cap: (
                        b"corrupt" if "coverage_view" in url else fetch(url, cap)
                    ),
                    MID,
                    coordinate,
                    "a" * 64,
                    "8" * 64,
                    "7" * 64,
                    "openssl",
                    prior,
                )

    def test_current_resolution_must_remain_exact_for_all_three(self):
        prior = {
            f.package: (dict(base_admission(), status="verified"), {})
            for f in (BASE, ALT, MID)
        }
        response = {
            "admissions": [prior[BASE.package][0]],
            "ambiguous": False,
            "has_more": False,
        }
        requests = []

        def fetch(url, cap):
            requests.append(url)
            return q.canonical(response)

        recheck_exact_current(fetch, "a" * 64, "8" * 64, prior)
        self.assertEqual(len(requests), 3)
        self.assertTrue(all("build_profile_sha256=" + "8" * 64 in u for u in requests))
        response["admissions"][0] = dict(
            response["admissions"][0], verification_id="changed"
        )
        with self.assertRaises(QualificationError):
            recheck_exact_current(fetch, "a" * 64, "8" * 64, prior)

    def test_child_covering_head_must_precede_parent_seal(self):
        for late in (20, 21):
            parent, manifest, coverage, outputs, prior = dependent()
            prior[BASE.package]["signed_head_seq"] = late
            coverage["dependent"]["dependencies"][0]["signed_head_seq"] = late
            outputs["registry_dependencies"][0]["signed_head_seq"] = late
            outputs["registry_dependency"]["signed_head_seq"] = late
            with self.subTest(late=late), self.assertRaises(QualificationError):
                validate_lineage(MID, parent, manifest, coverage, outputs, prior)

    def test_final_roster_and_same_artifact_worker_gate(self):
        prior = {
            f.package: dict(
                base_admission(), log_entry_seq=10 + i, signed_head_seq=14 + i
            )
            for i, f in enumerate((BASE, ALT, MID))
        }
        expected = expected_final_lineage(prior)
        self.assertEqual(
            [v["pin"]["name"] for v in expected],
            [ALT.package, MID.package, BASE.package],
        )
        self.assertEqual(
            [v["pin"]["inherited"] for v in expected], [False, False, True]
        )
        export, lock, image = (
            "a" * 64,
            "b" * 64,
            "ghcr.io/stubbi/qed-verify@sha256:" + "c" * 64,
        )
        claim = {
            "kernels": {name: "ok" for name in q.KERNELS | q.ADVISORY},
            "axioms": ["propext"],
            "conditional": False,
        }

        def step(name, kind, outputs, counts=True, verdict="ok", command=None):
            return {
                "name": name,
                "kind": kind,
                "outputs": outputs,
                "counts": counts,
                "verdict": verdict,
                "sandbox": "trusted"
                if name in ("analyze", "seal")
                else "job:gvisor-qed",
                "image": image,
                "exit_code": 0,
                "signal": None,
                "command": command or [],
            }

        steps = [
            step(
                "fetch:source",
                "fetch",
                {
                    "commit": FINAL_REV,
                    "path": "registry-final",
                    "lean_toolchain": q.RELEASE,
                    "manifest_sha256": lock,
                },
            ),
            step(
                "build:registry-project",
                "build",
                {
                    "registry_dependencies": copy.deepcopy(expected),
                    "registry_dependency": None,
                    "registry_build_key": "d" * 64,
                    "registry_source_tree_sha256": "e" * 64,
                    "registry_source_lock_sha256": lock,
                    "registry_closure_sha256": "f" * 64,
                    "registry_override_sha256": "1" * 64,
                },
            ),
            step(
                "check:modules",
                "analyze",
                {
                    "root_imports": sorted(
                        [m for f in (BASE, ALT, MID) for m in f.own_modules]
                        + ["QedRegistryFinal"]
                    ),
                    "root_olean_sha256": "2" * 64,
                    "root_olean_bytes": 25,
                },
            ),
            step("export:project", "export", {}),
            step("analyze", "analyze", {"project_export_sha256": export}),
        ]
        for name in sorted(q.KERNELS | q.ADVISORY):
            steps.append(
                step(
                    name,
                    "kernel",
                    {
                        "binary_sha256": "3" * 64,
                        "input": "fresh" if name in q.KERNELS else "export",
                        "export_sha256": export,
                    },
                    name in q.KERNELS,
                    command=["--fresh", "QedRoot"] if name in q.KERNELS else [],
                )
            )
        steps.extend(
            [
                step("capture:registry-package", "analyze", {}, False, "fault"),
                step("seal", "seal", {}),
            ]
        )
        steps[2]["command"] = [
            "/opt/qed-export/v4.33.1/bin/qed-modcheck",
            "--root",
            "/work/root/QedRoot.olean",
            *steps[2]["outputs"]["root_imports"],
        ]
        for i, s in enumerate(steps):
            s["idx"] = i
        with patch.object(q, "check_isolated_step") as isolated:
            self.assertEqual(
                validate_final_steps(steps, claim, image, lock, prior, "8" * 64, 20)[
                    "status"
                ],
                "same_artifacts_full_replay",
            )
            self.assertEqual(isolated.call_count, 10)
            for name in (
                "original-fallback-revision",
                "different-child",
                "inherited",
                "fallback",
                "missing-root",
                "late-child",
                "bad-kernel",
                "wrong-analyzer-sandbox",
                "wrong-source-image",
                "wrong-seal-exit",
                "wrong-root-argv",
                "wrong-root-binary",
            ):
                bad, bad_prior, bad_claim = copy.deepcopy((steps, prior, claim))
                if name == "original-fallback-revision":
                    bad[0]["outputs"]["commit"] = ORIGINAL_FINAL_REV
                elif name == "different-child":
                    bad[1]["outputs"]["registry_dependencies"][0]["manifest_sha256"] = (
                        "4" * 64
                    )
                elif name == "inherited":
                    bad[1]["outputs"]["registry_dependencies"][-1]["pin"][
                        "inherited"
                    ] = False
                elif name == "fallback":
                    bad[1]["name"] = "build:project"
                elif name == "missing-root":
                    bad[2]["outputs"]["root_imports"].remove("QedRegistryAltUnused")
                elif name == "late-child":
                    bad_prior[MID.package]["signed_head_seq"] = 20
                elif name == "wrong-analyzer-sandbox":
                    bad[4]["sandbox"] = "other"
                elif name == "wrong-source-image":
                    bad[0]["image"] = "other"
                elif name == "wrong-seal-exit":
                    bad[-1]["exit_code"] = 3
                elif name == "wrong-root-argv":
                    bad[2]["command"].remove("QedRegistryAltUnused")
                elif name == "wrong-root-binary":
                    bad[2]["command"][0] = "/opt/other/qed-modcheck"
                else:
                    bad_claim["kernels"].pop(next(iter(q.KERNELS)))
                with self.subTest(name=name), self.assertRaises(QualificationError):
                    validate_final_steps(
                        bad, bad_claim, image, lock, bad_prior, "8" * 64, 20
                    )


if __name__ == "__main__":
    unittest.main()
