"""Stock Lake transport trial for the fixed reviewed transitive fixture."""

from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time

from registry_qualification import (
    MAX_OBJECT,
    QualificationError,
    checked_bytes,
    decode,
    hex_id,
    lake_env,
    require,
    run,
    verify_files,
)


@dataclass(frozen=True)
class Fixture:
    package: str
    directory: str
    revision: str
    own_modules: tuple[str, ...]
    used_modules: tuple[str, ...]


BASE = Fixture(
    "qed_registry_base",
    "registry-base",
    "72d92cf3a62731142755e7714691dc9020d38412",
    ("QedRegistryBase", "QedRegistryListSum", "QedRegistryScalar"),
    ("QedRegistryBase", "QedRegistryListSum", "QedRegistryScalar"),
)
ALT = Fixture(
    "qed_registry_alt",
    "registry-alt",
    BASE.revision,
    ("QedRegistryAlt", "QedRegistryAltUnused"),
    ("QedRegistryAlt",),
)
MID = Fixture(
    "qed_registry_client",
    "registry-client",
    "fc7057039db6f5d03626f75adbaadb7b5425d76b",
    ("QedRegistryClient",),
    ("QedRegistryClient",),
)
FIXTURES = (BASE, ALT, MID)
# The first public Final run took ordinary fallback. A separately approved
# repeat must name a distinct, already public Git revision of the same
# fixture bytes; it must not relabel that earlier run.
ORIGINAL_FINAL_REV = "dcad7ca1ba2bf2946a792004647a8764b60bfef1"
FINAL_REV = "64bd08b14dd7c7eb4b04bb30d4bc2cdb7a722d68"
FINAL_SOURCE_TREE = "f5dd3769849f257787aaeed86a421acde648974b"
FINAL_LOCK_SHA256 = "a21ad5968efeb76a498344211248eb6d9be09825fdca5361bb86fd2481e7682e"
REPO_URL = "https://github.com/stubbi/qed-examples"


@dataclass(frozen=True)
class Delivery:
    fixture: Fixture
    root: str
    mapping: tuple[str, int]
    archives: dict[str, tuple[str, int]]
    sources: dict[str, tuple[str, int]]
    restored: dict[str, tuple[str, int]]


def route_table(deliveries):
    """Derive the only routes the relay may send to the public registry."""
    require(
        len(deliveries) == len(FIXTURES)
        and {d.fixture for d in deliveries} == set(FIXTURES)
        and len({d.root for d in deliveries}) == len(FIXTURES),
        "exact fixture delivery roster differs",
    )
    table = {}

    def add(local, upstream, identity):
        require(
            local not in table
            and isinstance(identity, tuple)
            and len(identity) == 2
            and hex_id(identity[0])
            and type(identity[1]) is int
            and 0 < identity[1] <= MAX_OBJECT,
            "invalid or duplicate exact delivery identity",
        )
        table[local] = (upstream, identity)

    for d in deliveries:
        require(
            re.fullmatch(r"/api/v1/packages/[0-9a-f]{64}/[0-9a-f]{64}", d.root)
            is not None
            and len(d.archives) == len(d.fixture.own_modules),
            "exact package coordinates or archive roster differs",
        )
        suffix = f"/{d.fixture.package}/{d.fixture.revision}.jsonl"
        add("/r" + suffix, d.root + "/lake/revisions" + suffix, d.mapping)
        for lake_hash, identity in d.archives.items():
            require(hex_id(lake_hash, 16), "noncanonical Lake archive index")
            suffix = f"/{d.fixture.package}/{lake_hash}.art"
            add("/a" + suffix, d.root + "/lake/artifacts" + suffix, identity)
    return table


def validate_final_lock(lock):
    """Check the whole stock manifest, including its parent-relative inherited bit."""
    rows = [
        {
            "url": REPO_URL,
            "type": "git",
            "subDir": f.directory,
            "scope": "",
            "rev": f.revision,
            "name": f.package,
            "manifestFile": "lake-manifest.json",
            "inputRev": f.revision,
            "inherited": f == BASE,
            "configFile": "lakefile.toml",
        }
        for f in (ALT, MID, BASE)
    ]
    require(
        lock
        == {
            "version": "1.2.0",
            "packagesDir": ".lake/packages",
            "packages": rows,
            "name": "qed_registry_final",
            "lakeDir": ".lake",
            "fixedToolchain": False,
        },
        "exact final fixture lock differs",
    )
    return True


@contextmanager
def checked_graph_relay(fetch, deliveries):
    """Expose only fixed exact routes; admit each once and hash before sending."""
    routes = route_table(deliveries)
    seen, hits, errors = set(), [], []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            with lock:
                route = routes.get(self.path)
                if route is None:
                    errors.append("unselected stock request")
                    status = 404
                elif self.path in seen:
                    errors.append("repeat stock request")
                    status = 409
                else:
                    seen.add(self.path)
                    status = 200
            if status != 200:
                self.send_error(status)
                return
            upstream, expected = route
            try:
                raw = checked_bytes(fetch(upstream, expected[1]), *expected)
            except (
                QualificationError,
                OSError,
                http.client.HTTPException,
                TimeoutError,
            ):
                with lock:
                    errors.append("stock response could not be verified")
                self.send_error(502)
                return
            with lock:
                hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(raw)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.hits, server.errors = hits, errors
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def git_env():
    return {
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "file",
    }


def copy_fixture_source(repo, root, directory, revision, expected):
    """Copy exact tracked regular source files from the reviewed revision."""
    root.mkdir(parents=True)
    env = git_env()
    _, listing = run(["git", "ls-tree", "-r", revision, directory], repo, env)
    paths = set()
    for row in listing.splitlines():
        metadata, path = row.split("\t", 1)
        mode, kind, _ = metadata.split()
        require(
            mode == "100644" and kind == "blob" and path.startswith(directory + "/"),
            "fixture has a non-regular source path",
        )
        name = path.removeprefix(directory + "/")
        require(
            re.fullmatch(r"[A-Za-z0-9_.-]+", name) is not None
            and name not in (".", "..")
            and name not in paths,
            "fixture source path differs",
        )
        paths.add(name)
        raw = subprocess.check_output(
            ["git", "show", f"{revision}:{path}"], cwd=repo, env=env, timeout=15
        )
        require(len(raw) <= 1 << 20, "fixture source exceeds read bound")
        (root / name).write_bytes(raw)
    require(paths == set(expected), "exact fixture source roster differs")


def clone_dependency(repo, root, fixture):
    """Populate the pinned Lake package checkout from local reviewed Git history."""
    package = root / ".lake/packages" / fixture.package
    package.parent.mkdir(parents=True, exist_ok=True)
    env = git_env()
    run(
        ["git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", repo, package],
        root,
        env,
    )
    run(["git", "checkout", "--quiet", "--detach", fixture.revision], package, env)
    run(["git", "remote", "set-url", "origin", REPO_URL], package, env)
    _, revision = run(["git", "rev-parse", "HEAD"], package, env)
    require(
        revision.strip() == fixture.revision, "exact dependency Git revision differs"
    )
    return package / fixture.directory


def exact_final_source_lock(repo):
    """Require the repeat and original public fixture's identical exact subtree and lock."""
    require(FINAL_REV != ORIGINAL_FINAL_REV, "repeat source revision must be distinct")
    locks = []
    for revision in (ORIGINAL_FINAL_REV, FINAL_REV):
        _, tree = run(["git", "rev-parse", f"{revision}:registry-final"], repo, git_env())
        require(tree.strip() == FINAL_SOURCE_TREE, "exact Final source subtree differs")
        raw = subprocess.check_output(
            ["git", "show", f"{revision}:registry-final/lake-manifest.json"],
            cwd=repo,
            env=git_env(),
            timeout=15,
        )
        require(len(raw) <= 1 << 20, "Final source lock exceeds bound")
        checked_bytes(raw, FINAL_LOCK_SHA256)
        validate_final_lock(decode(raw))
        locks.append(raw)
    require(locks[0] == locks[1], "repeat Final lock bytes differ from the original")
    return locks[1]


def clone_final(repo, root):
    lock = exact_final_source_lock(repo)
    copy_fixture_source(
        repo,
        root,
        "registry-final",
        FINAL_REV,
        {
            ".gitignore",
            "LICENSE",
            "QedRegistryFinal.lean",
            "README.md",
            "lake-manifest.json",
            "lakefile.toml",
            "lean-toolchain",
        },
    )
    require((root / "lake-manifest.json").read_bytes() == lock, "copied Final lock differs")
    return {
        fixture.package: clone_dependency(repo, root, fixture) for fixture in FIXTURES
    }


def module_files(modules):
    return {
        f".lake/build/{directory}/{module}{suffix}"
        for module in modules
        for directory, suffix in (
            ("lib/lean", ".olean"),
            ("lib/lean", ".ilean"),
            ("ir", ".c"),
        )
    }


def build_names(log, action):
    return set(re.findall(r"\b" + action + r"\s+(QedRegistry[A-Za-z0-9]+)", log))


def verify_dependency_source(repo, dependency, delivery):
    f = delivery.fixture
    _, listing = run(
        ["git", "ls-tree", "-r", "--name-only", f.revision, f.directory],
        repo,
        git_env(),
    )
    require(
        {p.removeprefix(f.directory + "/") for p in listing.splitlines()}
        == set(delivery.sources),
        "exact dependency source roster differs",
    )
    verify_files(dependency, delivery.sources)
    require(
        set(delivery.restored) == module_files(f.used_modules)
        and not any(
            (dependency / path).exists() for path in module_files(f.own_modules)
        ),
        "expected compiled roster or fresh checkout differs",
    )


def measure_graph(repo, lean_root, deliveries, fetch):
    """Measure fresh stock Lake cold/lazy builds over exact checked artifact routes."""
    routes = route_table(deliveries)
    by_package = {d.fixture.package: d for d in deliveries}
    lake = lean_root / "bin/lake"
    used = {m for f in FIXTURES for m in f.used_modules}
    result = {}
    with tempfile.TemporaryDirectory(prefix="qed-registry-graph-trial.") as tmp:
        workspace = Path(tmp)
        with checked_graph_relay(fetch, deliveries) as relay:
            for mode in ("cold", "lazy"):
                trial = workspace / mode
                trial.mkdir()
                start = time.monotonic()
                client = trial / "client"
                deps = clone_final(repo, client)
                for package, dep in deps.items():
                    verify_dependency_source(repo, dep, by_package[package])
                # A stock cache mapping lookup in Mid loads Mid's own workspace.
                # Supply its pinned nested source checkout locally in both arms,
                # so no Git network fallback is possible during the trial.
                nested = clone_dependency(repo, deps[MID.package], BASE)
                verify_dependency_source(repo, nested, by_package[BASE.package])
                config = trial / "lake.toml"
                config.write_text(
                    ""
                    if mode == "cold"
                    else f"""cache.defaultService = "qed"
[[cache.service]]
name = "qed"
kind = "s3"
artifactEndpoint = "http://127.0.0.1:{relay.server_port}/a"
revisionEndpoint = "http://127.0.0.1:{relay.server_port}/r"
"""
                )
                env = lake_env(trial, lean_root, config)
                env["GIT_ALLOW_PROTOCOL"] = "file"
                result[mode + "_setup_seconds"] = time.monotonic() - start
                mapping_paths = {f"/r/{f.package}/{f.revision}.jsonl" for f in FIXTURES}
                if mode == "lazy":
                    result["mapping_seconds"] = sum(
                        run(
                            [
                                lake,
                                "cache",
                                "get",
                                "--service=qed",
                                f"--scope={f.package}",
                                f"--rev={f.revision}",
                                "--mappings-only",
                            ],
                            deps[f.package],
                            env,
                        )[0]
                        for f in FIXTURES
                    )
                    require(
                        set(relay.hits) == mapping_paths
                        and len(relay.hits) == len(FIXTURES)
                        and not relay.errors,
                        "stock exact mapping roster differs",
                    )
                command = [lake, "-v", "build"]
                if mode == "cold":
                    command.insert(1, "--no-cache")
                seconds, log = run(command, client, env)
                result[mode + "_build_seconds"] = seconds
                require(
                    (client / ".lake/build/lib/lean/QedRegistryFinal.olean").is_file(),
                    "final theorem did not build",
                )
                if mode == "cold":
                    require(
                        build_names(log, "Built") == used | {"QedRegistryFinal"}
                        and not relay.hits,
                        "cold trial did not compile the exact used closure",
                    )
                    continue
                require(
                    build_names(log, "Built") == {"QedRegistryFinal"}
                    and build_names(log, "Fetched") == used
                    and not relay.errors,
                    "lazy trial rebuilt a dependency or did not fetch the complete used closure",
                )
                archives = [path for path in relay.hits if path.startswith("/a/")]
                require(
                    len(relay.hits) == len(archives) + len(mapping_paths)
                    and set(relay.hits) - set(archives) == mapping_paths
                    and all(
                        sum(
                            path.startswith("/a/" + f.package + "/")
                            for path in archives
                        )
                        == len(f.used_modules)
                        for f in FIXTURES
                    ),
                    "lazy archive roster differs",
                )
                for package, dep in deps.items():
                    d = by_package[package]
                    verify_files(dep, d.restored)
                    require(
                        not any(
                            (dep / path).exists()
                            for path in module_files(
                                set(d.fixture.own_modules) - set(d.fixture.used_modules)
                            )
                        ),
                        "unused module was restored",
                    )
                result["mapping_count"] = len(mapping_paths)
                result["archive_count"] = len(archives)
                result["archive_bytes"] = sum(routes[path][1][1] for path in archives)
                result["restored_artifact_count"] = sum(
                    len(d.restored) for d in deliveries
                )
                result["verified_archives"] = {
                    path.removeprefix("/a/"): {
                        "sha256": routes[path][1][0],
                        "bytes": routes[path][1][1],
                    }
                    for path in sorted(archives)
                }
                result["restored_artifacts"] = {
                    package: {p: digest for p, (digest, _) in d.restored.items()}
                    for package, d in by_package.items()
                }
                result["unused_alt_not_fetched"] = True
                before = list(relay.hits)
                seconds, log = run([lake, "-v", "build"], client, env)
                require(
                    relay.hits == before
                    and not relay.errors
                    and not build_names(log, "Built")
                    and not build_names(log, "Fetched"),
                    "warm repeat requested or rebuilt dependencies",
                )
                for package, dep in deps.items():
                    verify_files(dep, by_package[package].restored)
                result["warm_seconds"] = seconds
                result["warm_zero_requests"] = True
    return result
