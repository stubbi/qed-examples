"""Independent evidence gate for the reviewed Base, Alt and Mid admissions."""

from registry_graph_trial import BASE, ALT, MID, FIXTURES
from registry_qualification import REPO, LEAN_REV, hex_id, require
import re


COORDINATES = (
    "build_key",
    "manifest_sha256",
    "transport_sha256",
    "verification_id",
    "attestation_sha256",
    "log_entry_seq",
    "log_entry_sha256",
    "signed_head_seq",
    "signed_head_sha256",
    "signing_key_sha256",
)


def selected_row(fixture, prior, *, inherited=False):
    """Construct only an exact previously qualified child coordinate."""
    require(
        fixture in FIXTURES and fixture.package in prior,
        "missing independently checked child",
    )
    child = prior[fixture.package]
    require(
        all(
            hex_id(child[k])
            for k in COORDINATES
            if k not in ("verification_id", "log_entry_seq", "signed_head_seq")
        )
        and isinstance(child["verification_id"], str)
        and re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", child["verification_id"]
        )
        and type(child["log_entry_seq"]) is int
        and type(child["signed_head_seq"]) is int
        and 0 < child["log_entry_seq"] <= child["signed_head_seq"],
        "invalid exact child admission",
    )
    pin = {
        "name": fixture.package,
        "scope": "",
        "repository": REPO,
        "commit": fixture.revision,
        "subdirectory": fixture.directory,
        "input_revision": fixture.revision,
        "inherited": inherited,
    }
    return {"pin": pin, **{k: child[k] for k in COORDINATES}}


def expected_lineage(fixture, prior):
    """Select exact earlier independently qualified admissions, never a source alias."""
    require(fixture in FIXTURES, "unreviewed fixture")
    return [selected_row(BASE, prior)] if fixture == MID else []


def expected_final_lineage(prior):
    """Final's stock lock lists Alt, Mid and inherited Base, in that order."""
    return [selected_row(f, prior, inherited=f == BASE) for f in (ALT, MID, BASE)]


def expected_edges(fixture, prior):
    return [
        {
            "name": row["pin"]["name"],
            "build_key": row["build_key"],
            "manifest_sha256": row["manifest_sha256"],
            "role": "lean",
            "options": {},
        }
        for row in expected_lineage(fixture, prior)
    ]


def replay_roster(fixture):
    return sorted(
        (*BASE.own_modules, *fixture.own_modules)
        if fixture == MID
        else fixture.own_modules
    )


def validate_lineage(fixture, admission, manifest, coverage, outputs, prior):
    """Require exact sealed graph and current independently checked child coordinates."""
    selected = expected_lineage(fixture, prior)
    build = manifest["build"]
    require(
        build["dependency_edges"] == expected_edges(fixture, prior)
        and hex_id(outputs.get("registry_closure_sha256")),
        "sealed dependency build differs",
    )
    if not selected:
        require(
            coverage["schema"] == "qed.registry-package-coverage/v2"
            and coverage.get("dependent") is None
            and outputs.get("registry_dependencies", []) == []
            and outputs.get("registry_dependency") is None
            and outputs.get("registry_override_sha256") is None,
            "leaf admission contains dependency evidence",
        )
        return True
    child = selected[0]
    require(
        prior[BASE.package]["build_profile_sha256"] == admission["build_profile_sha256"]
        and child["signed_head_seq"] < admission["log_entry_seq"]
        and hex_id(outputs.get("registry_override_sha256"))
        and outputs.get("registry_dependencies") == selected
        and outputs.get("registry_dependency")
        == {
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
        "sealed dependency selection differs",
    )
    roots = [
        {"kind": "toolchain", "manifest_sha256": build["toolchain_manifest_sha256"]},
        {"kind": "local", "source_tree_sha256": build["source_tree_sha256"]},
        {"kind": "dependency", "manifest_sha256": child["manifest_sha256"]},
        {"kind": "synthetic", "olean_sha256": coverage["root_olean_sha256"]},
    ]
    require(
        coverage["schema"] == "qed.registry-package-coverage/v3"
        and coverage.get("dependent")
        == {
            "dependencies": selected,
            "closure_sha256": outputs["registry_closure_sha256"],
            "override_sha256": outputs["registry_override_sha256"],
            "own_modules": sorted(fixture.own_modules),
            "replay_modules": replay_roster(fixture),
            "roots": roots,
        },
        "sealed dependent coverage or root roster differs",
    )
    return True


PART_NAMES = {
    "olean": "olean",
    "olean_server": "olean.server",
    "olean_private": "olean.private",
    "ir_sig": "ir.sig",
    "ir": "ir",
}


def validate_normalized_view(view, module, fixture, manifest, tools, prior):
    """Check the normalized own module's exact root slots, ordered edges and part bytes."""
    selected = expected_lineage(fixture, {k: v[0] for k, v in prior.items()})
    roots = [{"kind": "toolchain"}, {"kind": "local"}] + [
        {"kind": "package", "manifest_sha256": row["manifest_sha256"]}
        for row in selected
    ]
    identity = module["identity"]
    expected_schema = "qed.ordinary-package-import-view/" + ("v2" if selected else "v1")
    require(
        view.get("schema") == expected_schema
        and view.get("mode") == "module"
        and view.get("target") == identity["module"]
        and view.get("lean_githash") == LEAN_REV
        and view.get("toolchain_manifest_sha256")
        == identity["toolchain_manifest_sha256"]
        and view.get("roots") == roots
        and view.get("toolchain_root_index") == 0
        and view.get("effective_search_order") == [*range(len(roots)), 0]
        and type(view.get("trust_level")) is int
        and view["trust_level"] == 0
        and view.get("ordinary_names_disjoint") is True
        and view.get("ordinary_selected_constants_match") is True,
        "normalized ordinary view identity differs",
    )
    rows, parts = view["modules"], view["parts"]
    require(
        isinstance(rows, list)
        and len(rows) <= 2048
        and isinstance(parts, list)
        and len(parts) <= 10240,
        "normalized view exceeds bounds",
    )
    loaded = {row["module"]: row for row in rows}
    regions = {(p["region"]["root_index"], p["region"]["path"]): p for p in parts}
    require(
        len(loaded) == len(rows) and len(regions) == len(parts),
        "duplicate normalized view identity",
    )

    packages = {a["manifest_sha256"]: p for a, p in prior.values()}

    def part(region, name, expected):
        index, path = region["root_index"], region["path"]
        suffix = PART_NAMES.get(expected["kind"])
        row = regions.get((index, path))
        require(
            type(region.get("bytes")) is int
            and 0 < region["bytes"] <= 32 << 20
            and type(index) is int
            and 0 <= index < len(roots)
            and suffix is not None
            and region["part"] == suffix
            and path == name.replace(".", "/") + "." + suffix
            and row is not None
            and row["region"] == region
            and row["sha256"] == expected["sha256"],
            "normalized import region or part SHA differs",
        )
        if index != 0:
            package = (
                manifest if index == 1 else packages[roots[index]["manifest_sha256"]]
            )
            file_path = ".lake/build/lib/lean/" + path
            files = [f for f in package["files"] if f["path"] == file_path]
            require(
                len(files) == 1
                and files[0]["size"] == region["bytes"]
                and files[0]["sha256"] == expected["sha256"],
                "normalized package part length differs",
            )

    target = view["target_loaded_oleans"]
    require(
        isinstance(target, list)
        and len(target) == len(module["parts"]) == 1
        and target[0]["root_index"] == 1,
        "normalized target part differs",
    )
    part(target[0], identity["module"], module["parts"][0])

    direct = view["direct_imports"]
    require(
        len(direct) == len(module["imports"]),
        "normalized ordered direct import count differs",
    )
    for observed, edge in zip(direct, module["imports"]):
        name, origin = edge["module"], edge["origin"]
        flags = [observed[k] for k in ("import_all", "is_exported", "is_meta")]
        require(
            all(type(flag) is bool for flag in flags)
            and observed["module"] == name
            and edge["mode"] == "lean4331-a%d-e%d-m%d" % tuple(flags)
            and name in loaded,
            "normalized ordered import flags differ",
        )
        imported = loaded[name]
        selected_parts = imported["oleans"] + imported["ir_parts"]
        require(
            selected_parts
            and len(selected_parts) == len(edge["parts"])
            and all(
                type(r["root_index"]) is int and 0 <= r["root_index"] < len(roots)
                for r in selected_parts
            ),
            "normalized import part roster differs",
        )
        require(
            all(roots[r["root_index"]] == origin for r in selected_parts),
            "normalized imported part origin differs",
        )
        for region, expected in zip(selected_parts, edge["parts"]):
            part(region, name, expected)
        if origin["kind"] == "toolchain":
            listed = [m["parts"] for m in tools["modules"] if m["module"] == name]
        elif origin["kind"] == "local":
            listed = [
                [{"kind": p["kind"], "sha256": p["sha256"]} for p in m["parts"]]
                for m in manifest["modules"]
                if m["identity"]["module"] == name
            ]
        else:
            require(
                origin.get("manifest_sha256") in packages,
                "normalized import names no selected package",
            )
            listed = [
                [{"kind": p["kind"], "sha256": p["sha256"]} for p in m["parts"]]
                for m in packages[origin["manifest_sha256"]]["modules"]
                if m["identity"]["module"] == name
            ]
        require(
            listed == [edge["parts"]],
            "normalized import differs from selected immutable manifest",
        )
    return True


def validate_source_tree(tree, by_path):
    """Bind every flat regular source file to its sealed source-tree identity."""
    files = {
        path: (f["sha256"], f["size"])
        for path, f in by_path.items()
        if f["role"] == "source"
    }
    entries = [
        {"kind": "file", "path": path, "mode": 420, "bytes": size, "sha256": digest}
        for path, (digest, size) in sorted(files.items())
    ]
    require(
        files
        and all(
            re.fullmatch(r"[A-Za-z0-9_.-]+", path) and path not in (".", "..")
            for path in files
        )
        and tree == {"schema": "qed.source-tree/v1", "entries": entries},
        "source-tree descriptor differs from exact regular source roster",
    )
    return files


def validate_coordinates(coords):
    require(
        isinstance(coords, dict) and set(coords) == {f.package for f in FIXTURES},
        "expected all three exact package coordinates",
    )
    for coordinate in coords.values():
        require(
            isinstance(coordinate, dict)
            and set(coordinate)
            == {"manifest_sha256", "transport_sha256", "verification_id"}
            and all(
                hex_id(coordinate[k]) for k in ("manifest_sha256", "transport_sha256")
            )
            and isinstance(coordinate["verification_id"], str)
            and re.fullmatch(
                r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
                coordinate["verification_id"],
            ),
            "invalid exact package admission coordinate",
        )
    require(
        all(
            len({v[k] for v in coords.values()}) == len(FIXTURES)
            for k in ("manifest_sha256", "transport_sha256", "verification_id")
        ),
        "duplicate exact admission coordinate",
    )
    return coords


def check_ordinary_step(step, kind, sandbox, image):
    require(
        step is not None
        and step.get("kind") == kind
        and step["counts"] is True
        and step["verdict"] == "ok"
        and step.get("sandbox") == sandbox
        and step.get("image") == image
        and type(step.get("exit_code")) is int
        and step["exit_code"] == 0
        and step.get("signal") is None,
        "counted ordinary step identity differs",
    )


def check_root_command(step, roster):
    command = step.get("command")
    require(
        isinstance(command, list)
        and len(command) == len(roster) + 3
        and isinstance(command[0], str)
        and command[0] == "/opt/qed-export/v4.33.1/bin/qed-modcheck"
        and command[1:] == ["--root", "/work/root/QedRoot.olean", *roster],
        "counted replay root command differs",
    )


def qualify_graph_package(
    fetch, fixture, coordinate, toolchain, profile, log_key, openssl, prior
):
    """Verify one package with full independent evidence and exact child admission."""
    import registry_qualification as q
    from registry_graph_trial import Delivery, module_files
    from urllib.parse import urlencode

    prior_admissions = {k: v[0] for k, v in prior.items()}

    def lineage_check(admission, manifest, coverage, outputs, by_name):
        validate_lineage(
            fixture, admission, manifest, coverage, outputs, prior_admissions
        )
        source = by_name["fetch:source"]
        image = by_name["build:registry-project"]["image"]
        check_ordinary_step(source, "fetch", "job:gvisor-qed", image)
        check_ordinary_step(by_name["seal"], "seal", "trusted", image)
        check_root_command(by_name["check:modules"], replay_roster(fixture))
        source_outputs = source["outputs"]
        require(
            source_outputs["commit"] == fixture.revision
            and source_outputs["path"] == fixture.directory
            and source_outputs["lean_toolchain"] == q.RELEASE
            and source_outputs["manifest_sha256"] == coverage["source_lock_sha256"],
            "counted source identity differs from exact source lock",
        )

    admission, root, tools, files, _, mapping, archives, coverage, manifest = (
        q.qualify_exact_evidence(
            fetch,
            toolchain,
            coordinate["manifest_sha256"],
            coordinate["transport_sha256"],
            coordinate["verification_id"],
            log_key,
            openssl,
            source_identity=(
                REPO,
                fixture.revision,
                fixture.directory,
                fixture.package,
            ),
            own_modules=set(fixture.own_modules),
            replay_modules=set(replay_roster(fixture)),
            profile=profile,
            dependency_edges=expected_edges(fixture, prior_admissions),
            lineage_check=lineage_check,
        )
    )

    def get_object(kind, kwargs=None, cap=q.MAX_OBJECT):
        suffix = "?" + urlencode(kwargs) if kwargs else ""
        return fetch(f"{root}/objects/{kind}{suffix}", cap)

    source_tree = q.descriptor(
        get_object("source_tree"), manifest["build"]["source_tree_sha256"]
    )
    sources = validate_source_tree(source_tree, files)
    for module in manifest["modules"]:
        view = q.descriptor(
            get_object("module_view", {"module": module["identity"]["module"]}),
            module["identity"]["closure_sha256"],
        )
        validate_normalized_view(view, module, fixture, manifest, tools, prior)
    query = {
        "verification_id": admission["verification_id"],
        "attestation_sha256": admission["attestation_sha256"],
    }
    # Verify the bytes of every separately sealed observer view and synthesized root.
    # Semantic coverage already binds the roster, roots, axiom record, and build steps.
    for view in coverage["views"]:
        record = view["file"]
        require(
            0 < record["bytes"] <= q.MAX_OBJECT,
            "observer view exceeds public object bound",
        )
        raw = get_object(
            "coverage_view",
            {
                **query,
                "observer": q.OBSERVERS[view["observer"]],
                "target": view["target"],
            },
            record["bytes"],
        )
        q.checked_bytes(raw, record["sha256"], record["bytes"])
    size = coverage["root_olean_bytes"]
    require(0 < size <= q.MAX_OBJECT, "synthetic root exceeds public object bound")
    q.checked_bytes(
        get_object("synthetic_root", query, size), coverage["root_olean_sha256"], size
    )
    restored = {
        path: (files[path]["sha256"], files[path]["size"])
        for path in module_files(fixture.used_modules)
    }
    return (
        admission,
        manifest,
        tools,
        Delivery(fixture, root, mapping, archives, sources, restored),
    )


def recheck_exact_current(fetch, toolchain, profile, prior):
    """Require all the same admissions to remain presently eligible after the trial."""
    import registry_qualification as q
    from urllib.parse import urlencode

    for fixture in FIXTURES:
        expected, _ = prior[fixture.package]
        query = urlencode(
            {
                "repository": REPO,
                "commit": fixture.revision,
                "subdirectory": fixture.directory,
                "toolchain_manifest_sha256": toolchain,
                "build_profile_sha256": profile,
                "limit": 16,
            }
        )
        response = q.decode(
            fetch("/api/v1/packages/resolve?" + query, q.MAX_ATTESTATION)
        )
        require(
            response["has_more"] is False
            and response["ambiguous"] is False
            and len(response["admissions"]) == 1,
            "current admission became absent or ambiguous",
        )
        actual = response["admissions"][0]
        require(
            actual["status"] == "verified"
            and actual["build_profile_sha256"] == profile
            and all(actual[k] == expected[k] for k in COORDINATES),
            "current admission changed during external qualification",
        )
