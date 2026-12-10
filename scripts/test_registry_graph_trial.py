import copy
import hashlib
import urllib.error
import urllib.request
import tempfile
import threading
import os
import subprocess
import json
import unittest
from unittest.mock import patch
from pathlib import Path

from registry_qualification import lake_env, run, sha
from registry_graph_trial import (
    BASE,
    ALT,
    MID,
    FIXTURES,
    FINAL_REV,
    ORIGINAL_FINAL_REV,
    FINAL_SOURCE_TREE,
    FINAL_LOCK_SHA256,
    exact_final_source_lock,
    Delivery,
    QualificationError,
    route_table,
    validate_final_lock,
    checked_graph_relay,
    clone_final,
    copy_fixture_source,
    clone_dependency,
    measure_graph,
)


def delivery(fixture):
    return Delivery(
        fixture,
        "/api/v1/packages/" + str(FIXTURES.index(fixture) + 1) * 64 + "/" + "2" * 64,
        ("3" * 64, 123),
        {f"{i + 1:016x}": ("4" * 64, 321) for i in range(len(fixture.own_modules))},
        {},
        {},
    )


class GraphContract(unittest.TestCase):
    def test_routes_are_bound_to_each_exact_scope(self):
        values = [delivery(f) for f in FIXTURES]
        table = route_table(values)
        self.assertEqual(len(table), 9)  # 3 maps, 6 archives
        for d in values:
            self.assertEqual(
                table[f"/r/{d.fixture.package}/{d.fixture.revision}.jsonl"],
                (
                    d.root
                    + f"/lake/revisions/{d.fixture.package}/{d.fixture.revision}.jsonl",
                    d.mapping,
                ),
            )
            for digest, expected in d.archives.items():
                self.assertEqual(
                    table[f"/a/{d.fixture.package}/{digest}.art"],
                    (
                        d.root + f"/lake/artifacts/{d.fixture.package}/{digest}.art",
                        expected,
                    ),
                )

    def test_missing_and_duplicate_scopes_fail_closed(self):
        for values in (
            [delivery(BASE), delivery(ALT)],
            [delivery(BASE), delivery(BASE), delivery(MID)],
        ):
            with self.assertRaises(QualificationError):
                route_table(values)

    def test_foreign_root_or_noncanonical_artifact_fails(self):
        good = [delivery(f) for f in FIXTURES]
        bad = Delivery(
            BASE,
            "https://example.org/foreign",
            good[0].mapping,
            good[0].archives,
            {},
            {},
        )
        with self.assertRaises(QualificationError):
            route_table([bad, *good[1:]])
        bad = Delivery(
            BASE, good[0].root, good[0].mapping, {"latest": ("4" * 64, 321)}, {}, {}
        )
        with self.assertRaises(QualificationError):
            route_table([bad, *good[1:]])

    def test_relay_checks_exact_bytes_and_rejects_repeat_or_foreign_route(self):
        raw = b"exact checked mapping"
        digest = hashlib.sha256(raw).hexdigest()
        values = [
            Delivery(d.fixture, d.root, (digest, len(raw)), d.archives, {}, {})
            for d in (delivery(f) for f in FIXTURES)
        ]
        calls = []
        with checked_graph_relay(
            lambda path, cap: calls.append((path, cap)) or raw, values
        ) as server:
            self.assertIsNotNone(server, "checked relay not implemented")
            origin = f"http://127.0.0.1:{server.server_port}"
            path = f"/r/{BASE.package}/{BASE.revision}.jsonl"
            with urllib.request.urlopen(origin + path, timeout=5) as reply:
                self.assertEqual(reply.read(), raw)
            for url, status in ((path, 409), ("/r/foreign/not-a-revision.jsonl", 404)):
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(origin + url, timeout=5)
                self.assertEqual(e.exception.code, status)
                e.exception.close()
            self.assertEqual(len(calls), 1)
            self.assertEqual(server.hits, [path])
            self.assertEqual(len(server.errors), 2)

    def test_concurrent_duplicate_route_cannot_fetch_twice(self):
        raw = b"checked bytes"
        digest = hashlib.sha256(raw).hexdigest()
        values = [
            Delivery(d.fixture, d.root, (digest, len(raw)), d.archives, {}, {})
            for d in (delivery(f) for f in FIXTURES)
        ]
        entered, release = threading.Event(), threading.Event()
        calls, result = [], []

        def fetch(path, cap):
            calls.append((path, cap))
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test release missing")
            return raw

        with checked_graph_relay(fetch, values) as server:
            url = (
                f"http://127.0.0.1:{server.server_port}"
                f"/r/{BASE.package}/{BASE.revision}.jsonl"
            )

            def first():
                with urllib.request.urlopen(url, timeout=5) as reply:
                    result.append(reply.read())

            t = threading.Thread(target=first)
            t.start()
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(url, timeout=5)
                self.assertEqual(e.exception.code, 409)
                e.exception.close()
            finally:
                release.set()
                t.join(timeout=5)
            self.assertEqual(result, [raw])
            self.assertEqual(len(calls), 1)

    def test_relay_never_returns_bytes_with_wrong_digest(self):
        values = [delivery(f) for f in FIXTURES]
        with checked_graph_relay(lambda _path, _cap: b"wrong", values) as server:
            self.assertIsNotNone(server, "checked relay not implemented")
            origin = f"http://127.0.0.1:{server.server_port}"
            path = f"/r/{ALT.package}/{ALT.revision}.jsonl"
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(origin + path, timeout=5)
            self.assertEqual(e.exception.code, 502)
            e.exception.close()
            self.assertEqual(server.hits, [])
            self.assertEqual(len(server.errors), 1)

    def test_fresh_checkout_uses_all_exact_pinned_git_revisions(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "final"
            dependencies = clone_final(repo, root)
            self.assertEqual(set(dependencies), {f.package for f in FIXTURES})
            self.assertTrue(
                validate_final_lock(
                    json.loads((root / "lake-manifest.json").read_text())
                )
            )
            for f in FIXTURES:
                dep = dependencies[f.package]
                self.assertEqual(dep.name, f.directory)
                self.assertEqual(
                    subprocess.check_output(
                        ["git", "rev-parse", "HEAD"], cwd=dep, text=True
                    ).strip(),
                    f.revision,
                )
                self.assertFalse((dep / ".lake/build").exists())

    def test_repeat_fixture_has_identical_pinned_source_tree_and_lock(self):
        repo = Path(__file__).resolve().parents[1]
        self.assertNotEqual(FINAL_REV, ORIGINAL_FINAL_REV)
        self.assertEqual(FINAL_REV, "64bd08b14dd7c7eb4b04bb30d4bc2cdb7a722d68")
        for revision in (ORIGINAL_FINAL_REV, FINAL_REV):
            tree = subprocess.check_output(
                ["git", "rev-parse", f"{revision}:registry-final"], cwd=repo, text=True
            ).strip()
            self.assertEqual(tree, FINAL_SOURCE_TREE)
        raw = exact_final_source_lock(repo)
        self.assertEqual(sha(raw), FINAL_LOCK_SHA256)
        self.assertTrue(validate_final_lock(json.loads(raw)))

    def test_repeat_refuses_substituted_tree_lock_or_same_revision(self):
        repo = Path(__file__).resolve().parents[1]
        for field, value in (
            ("FINAL_SOURCE_TREE", "0" * 40),
            ("FINAL_LOCK_SHA256", "0" * 64),
            ("FINAL_REV", ORIGINAL_FINAL_REV),
        ):
            with self.subTest(field=field), patch(f"registry_graph_trial.{field}", value):
                with self.assertRaises(QualificationError):
                    exact_final_source_lock(repo)

    def test_stock_final_lock_names_direct_and_inherited_exact_revisions(self):
        lock = json.loads(
            (
                Path(__file__).resolve().parents[1]
                / "registry-final/lake-manifest.json"
            ).read_text()
        )
        self.assertTrue(validate_final_lock(lock))
        for key, value in (
            ("rev", "a" * 40),
            ("inherited", None),
            ("url", "https://example.org"),
        ):
            altered = copy.deepcopy(lock)
            altered["packages"][0][key] = value
            with self.assertRaises(QualificationError):
                validate_final_lock(altered)


@unittest.skipUnless(
    os.environ.get("QED_NATIVE_LEAN_ROOT"), "requires pinned native Lean"
)
class NativeGraphTransport(unittest.TestCase):
    def test_stock_exact_git_graph_restores_only_used_archives(self):
        repo = Path(__file__).resolve().parents[1]
        lean = Path(os.environ["QED_NATIVE_LEAN_ROOT"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "lake.toml"
            config.write_text("")
            env = lake_env(root, lean, config)
            env["GIT_ALLOW_PROTOCOL"] = "file"
            deliveries, upstream = [], {}
            for fixture in FIXTURES:
                dest = root / fixture.package
                names = set(
                    run(
                        [
                            "git",
                            "ls-tree",
                            "-r",
                            "--name-only",
                            fixture.revision,
                            fixture.directory,
                        ],
                        repo,
                    )[1].splitlines()
                )
                names = {x.removeprefix(fixture.directory + "/") for x in names}
                copy_fixture_source(
                    repo, dest, fixture.directory, fixture.revision, names
                )
                sources = {
                    n: (sha((dest / n).read_bytes()), (dest / n).stat().st_size)
                    for n in names
                }
                if fixture == MID:
                    clone_dependency(repo, dest, BASE)
                mapping = root / (fixture.package + ".jsonl")
                run(
                    [
                        lean / "bin/lake",
                        "--no-cache",
                        "-v",
                        "build",
                        *fixture.own_modules,
                        "-o",
                        mapping,
                    ],
                    dest,
                    env,
                )
                raw = mapping.read_bytes()
                coords = (
                    "/api/v1/packages/" + sha(fixture.package.encode()) + "/" + sha(raw)
                )
                upstream[
                    coords
                    + f"/lake/revisions/{fixture.package}/{fixture.revision}.jsonl"
                ] = raw
                archives = {}
                for row in raw.splitlines()[1:]:
                    _, name = json.loads(row)
                    data = (
                        Path(env["LAKE_CACHE_DIR"]) / "artifacts" / name
                    ).read_bytes()
                    lake_hash = name.removesuffix(".ltar")
                    archives[lake_hash] = (sha(data), len(data))
                    upstream[
                        coords + f"/lake/artifacts/{fixture.package}/{lake_hash}.art"
                    ] = data
                restored = {}
                for module in fixture.used_modules:
                    for suffix, directory in (
                        (".olean", "lib/lean"),
                        (".ilean", "lib/lean"),
                        (".c", "ir"),
                    ):
                        path = f".lake/build/{directory}/{module}{suffix}"
                        data = (dest / path).read_bytes()
                        restored[path] = (sha(data), len(data))
                deliveries.append(
                    Delivery(
                        fixture,
                        coords,
                        (sha(raw), len(raw)),
                        archives,
                        sources,
                        restored,
                    )
                )
            report = measure_graph(
                repo, lean, deliveries, lambda path, cap: upstream[path]
            )
            self.assertEqual(report.get("mapping_count"), 3)
            self.assertEqual(report.get("archive_count"), 5)
            self.assertEqual(report.get("restored_artifact_count"), 15)
            self.assertTrue(report.get("unused_alt_not_fetched"))
            self.assertTrue(report.get("warm_zero_requests"))


if __name__ == "__main__":
    unittest.main()
