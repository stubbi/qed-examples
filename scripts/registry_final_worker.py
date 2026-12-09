"""Independent public worker evidence for the exact final fixture."""

import re

from registry_graph_evidence import expected_final_lineage
from registry_graph_trial import FIXTURES, FINAL_REV
from registry_qualification import REPO, LEAN_REV, hex_id, require


def validate_final_steps(steps, claim, image, lock, prior, profile, parent_seq):
    """Require Final's counted registry build and full independent replay of all selected modules."""
    import registry_qualification as q

    require(
        q.pinned_image(image) is not None
        and isinstance(steps, list)
        and 0 < len(steps) <= 64
        and all(
            isinstance(s, dict)
            and isinstance(s.get("name"), str)
            and type(s.get("idx")) is int
            and s["idx"] == i
            and type(s.get("counts")) is bool
            for i, s in enumerate(steps)
        ),
        "invalid Final step sequence",
    )
    by_name = {s["name"]: s for s in steps}
    require(
        len(by_name) == len(steps)
        and all(s["verdict"] == "ok" for s in steps if s["counts"])
        and not {"build:project", "fetch:dependencies"} & by_name.keys()
        and {
            n
            for n, s in by_name.items()
            if s.get("kind") == "kernel" or n.startswith("kernel:")
        }
        == q.KERNELS | q.ADVISORY
        and claim.get("kernels") == {n: "ok" for n in q.KERNELS | q.ADVISORY}
        and claim["conditional"] is False
        and set(claim["axioms"]) <= {"propext", "Classical.choice", "Quot.sound"},
        "Final fallback, conditional claim or kernel roster differs",
    )
    required = {
        "build:registry-project": ("build", True),
        "check:modules": ("analyze", True),
        "export:project": ("export", True),
        **{n: ("kernel", n in q.KERNELS) for n in q.KERNELS | q.ADVISORY},
    }
    for n, (kind, counts) in required.items():
        s = by_name.get(n)
        require(
            s is not None and s.get("kind") == kind and s["counts"] is counts,
            "required Final step differs",
        )
        q.check_isolated_step(s, image)
    for n, kind in (
        ("fetch:source", "fetch"),
        ("analyze", "analyze"),
        ("seal", "seal"),
    ):
        s = by_name.get(n)
        require(
            s is not None
            and s.get("kind") == kind
            and s["counts"] is True
            and s["verdict"] == "ok",
            "required Final ordinary step differs",
        )
    source = by_name["fetch:source"]["outputs"]
    require(
        source["commit"] == FINAL_REV
        and source["path"] == "registry-final"
        and source["lean_toolchain"] == q.RELEASE
        and source["manifest_sha256"] == lock,
        "Final exact source lock differs",
    )
    selected = expected_final_lineage(prior)
    build = by_name["build:registry-project"]["outputs"]
    require(
        all(prior[f.package]["build_profile_sha256"] == profile for f in FIXTURES)
        and all(row["signed_head_seq"] < parent_seq for row in selected)
        and build["registry_dependencies"] == selected
        and build.get("registry_dependency") is None
        and build["registry_source_lock_sha256"] == lock
        and all(
            hex_id(build.get(k))
            for k in (
                "registry_build_key",
                "registry_source_tree_sha256",
                "registry_closure_sha256",
                "registry_override_sha256",
            )
        ),
        "Final exact same signed dependency selection differs",
    )
    # Count every selected ordinary module, even the deliberate unused module.
    roster = sorted([m for f in FIXTURES for m in f.own_modules] + ["QedRegistryFinal"])
    check = by_name["check:modules"]["outputs"]
    require(
        check["root_imports"] == roster
        and hex_id(check.get("root_olean_sha256"))
        and type(check["root_olean_bytes"]) is int
        and 0 < check["root_olean_bytes"] <= q.MAX_VIEW,
        "Final complete replay root differs",
    )
    analyze = by_name["analyze"]["outputs"]
    export = analyze.get("project_export_sha256")
    require(hex_id(export), "Final complete export digest missing")
    positions = {n: s["idx"] for n, s in by_name.items()}
    require(
        positions["fetch:source"]
        < positions["build:registry-project"]
        < positions["check:modules"]
        < positions["export:project"]
        < positions["analyze"]
        < min(positions[n] for n in q.KERNELS | q.ADVISORY)
        and max(positions[n] for n in q.KERNELS | q.ADVISORY) < positions["seal"],
        "Final ordinary step order differs",
    )
    for name in q.KERNELS | q.ADVISORY:
        step = by_name[name]
        out = step["outputs"]
        fresh = name in q.KERNELS
        require(
            hex_id(out.get("binary_sha256"))
            and out.get("input") == ("fresh" if fresh else "export"),
            "Final kernel input identity differs",
        )
        if fresh:
            require(
                step["command"][-2:] == ["--fresh", "QedRoot"],
                "Final fresh kernel did not replay complete root",
            )
        else:
            require(
                out.get("export_sha256") == export
                and not {
                    "checked_export_sha256",
                    "left_out_unsafe",
                    "left_out_partial",
                    "left_out",
                }
                & out.keys(),
                "Final advisory kernel did not read the complete export",
            )
    capture = by_name.get("capture:registry-package")
    require(
        capture is None or capture["counts"] is False,
        "optional Final capture counted toward proof verdict",
    )
    return {
        "status": "same_artifacts_full_replay",
        "selections": selected,
        "replay_modules": roster,
        "project_export_sha256": export,
        "root_olean_sha256": check["root_olean_sha256"],
        "kernel_count": len(q.KERNELS | q.ADVISORY),
        "optional_capture": capture["verdict"] if capture else None,
    }


def qualify_final_worker(fetch, verification, lock, profile, log_key, openssl, prior):
    """Independently check the exact public Final worker run, even if its optional capture refused."""
    import registry_qualification as q

    require(
        isinstance(verification, str)
        and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", verification),
        "invalid Final verification coordinate",
    )

    def get(path):
        return q.decode(fetch(path, q.MAX_ATTESTATION))

    record = get(f"/api/v1/verifications/{verification}")
    att = record["attestation"]
    seal = att["attestation_sha256"]
    claim, subject, env = att["claim"], att["subject"], att["environment"]
    require(
        record["id"] == verification
        and record["result"] == claim["result"] == "pass"
        and record["sealed"] is True
        and record["fixture"] is False
        and seal
        == record["attestation_sha256"]
        == q.sha(
            q.canonical({k: v for k, v in att.items() if k != "attestation_sha256"})
        )
        and att["schema"] == "qed.attestation/v3"
        and att["run"]["runner"] == att["run"]["operated_by"] == "qed"
        and att.get("research_dependency") is None
        and subject["kind"] == "project"
        and subject["repo"] in ("https://" + REPO, "https://" + REPO + ".git")
        and subject["commit"] == FINAL_REV
        and subject["path"] == "registry-final"
        and subject["manifest_sha256"] == lock
        and subject["toolchain_file"] == q.RELEASE
        and not subject.get("comparators")
        and env["toolchain"] == q.RELEASE
        and env["lean_githash"] == LEAN_REV
        and env["packages"] == {}
        and env["kernel_profile"] == "v4.33-fresh+v4.36-advisory",
        "Final ordinary sealed verification differs",
    )
    head, log = record["head"], record["log"]
    q.verify_head(head, log_key, openssl)
    q.verify_chain(
        get, log["prev"], log["seq"], head, seal, log["entry_sha256"], verification
    )
    image = env["images"]["verify"]
    require(
        q.sha(
            q.canonical(
                {
                    "schema": "qed.registry-build-profile/v1",
                    "recipe": "pure-lean-toml-offline-v1",
                    "release": q.RELEASE,
                    "verifier_image_sha256": q.pinned_image(image),
                }
            )
        )
        == profile,
        "Final build image differs from common exact build profile",
    )
    summary = validate_final_steps(
        att["steps"],
        claim,
        image,
        lock,
        {k: v[0] for k, v in prior.items()},
        profile,
        log["seq"],
    )
    return {
        **summary,
        "verification_id": verification,
        "attestation_sha256": seal,
        "image": image,
        "log_entry_seq": log["seq"],
        "signed_head_seq": head["seq"],
        "signed_head_sha256": head["head"],
        "started_at": att["run"]["started_at"],
        "finished_at": att["run"]["finished_at"],
    }
