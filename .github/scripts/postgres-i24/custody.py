"""Bind qualification, custody and later consumption to one immutable OCI manifest."""
import hashlib
import json
import os
import re
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
import runpy

R2 = "sha256:d8e2aab6dc9d5c460381449931d54acaf88224ad10093bd1b83d809e47c5f7e1"
SOURCE = "6dfec84376e2e092591149f4f4fba6589bcf20e6"
REGISTRY = "ghcr.io/samy-sosa/ovinoapp-devsecops-postgres"
VERIFIER = runpy.run_path(str(Path(__file__).resolve().parent.parent / "postgres-i23" / "verify.py"))
require = VERIFIER["require"]
read_json = VERIFIER["read_json"]
write_json = VERIFIER["write_json"]
sha256 = VERIFIER["sha256"]
verify_blob = VERIFIER["verify_blob"]
FILES = ("qualification.json", "oci-integrity.json", "manifest-digest.txt", "trivy.json",
         "trivy-db.json", "trivy-db.sha256", "trivy-exit.txt", "trivy-signature.txt",
         "sbom.cdx.json", "materials.sha256", "build-metadata.json",
         "base-manifest.json", "base-config.json", "status.txt", "runner.txt")


def valid_digest(value):
    require(isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value), "Invalid digest")
    return value


def validate_evidence(evidence):
    digest = valid_digest((evidence / "manifest-digest.txt").read_text().strip())
    q = read_json(evidence / "qualification.json")
    i = read_json(evidence / "oci-integrity.json")
    t = read_json(evidence / "trivy.json")
    s = read_json(evidence / "sbom.cdx.json")
    db = read_json(evidence / "trivy-db.json")
    metadata = t["Metadata"]
    manifest = i["manifest"]
    config = valid_digest(i["config_digest"])
    require((evidence / "status.txt").read_text().splitlines() == ["stage=complete", "exit=0"],
            "Qualification did not complete")
    require(q["manifest_digest"] == i["manifest_digest"] == digest, "Qualification digest mismatch")
    require(q["high"] == q["critical"] == q["trivy_exit"] == 0 and not q["high_critical_findings"]
            and (evidence / "trivy-exit.txt").read_text().strip() == "0", "Security gate failed")
    require(not any(r.get("Vulnerabilities") for r in t["Results"]), "Trivy findings present")
    now = datetime.now(timezone.utc)
    updated, expires = (datetime.fromisoformat(db[k].replace("Z", "+00:00"))
                        for k in ("UpdatedAt", "NextUpdate"))
    require(db["Version"] == 2 and updated <= now < expires, "Trivy DB not current")
    require(t["ArtifactName"].endswith("@" + digest), "Trivy scanned a different manifest")
    require(metadata["ImageID"] == manifest["config"]["digest"] == config, "Trivy config mismatch")
    diff_ids = metadata["DiffIDs"]
    require(diff_ids == metadata["ImageConfig"]["rootfs"]["diff_ids"]
            == [layer["DiffID"] for layer in metadata["Layers"]], "Trivy diff IDs mismatch")
    require([layer["Digest"] for layer in metadata["Layers"]] ==
            [layer["digest"] for layer in manifest["layers"]], "Trivy layers mismatch")
    base = read_json(evidence / "base-manifest.json")
    require(len(manifest["layers"]) == 9 and manifest["layers"][:-1] == base["layers"],
            "Unexpected base layer descriptors")
    root = s["metadata"]["component"]
    props = root["properties"]
    require(s["bomFormat"] == "CycloneDX" and root["name"].endswith("@" + digest)
            and [x["value"] for x in props if x["name"] == "aquasecurity:trivy:ImageID"] == [config]
            and sorted(x["value"] for x in props if x["name"] == "aquasecurity:trivy:DiffID") == sorted(diff_ids),
            "SBOM image identity mismatch")
    inventory = {(p["Name"], p["Version"]) for r in t["Results"] for p in r["Packages"]}
    components = {(c["name"], c.get("version")) for c in s["components"]}
    require(inventory <= components and len(s["components"]) == q["sbom_component_count"],
            "SBOM inventory incomplete")
    return digest, config, manifest, diff_ids


def verify_layout(layout, evidence):
    digest, config, manifest, diff_ids = validate_evidence(evidence)
    descriptors = read_json(layout / "index.json")["manifests"]
    require(len(descriptors) == 1 and descriptors[0]["digest"] == digest, "Unexpected OCI manifest")
    raw_manifest = verify_blob(layout, descriptors[0])
    require(read_json(raw_manifest) == manifest, "OCI manifest differs from qualified manifest")
    raw_config = verify_blob(layout, manifest["config"])
    require(read_json(raw_config)["rootfs"]["diff_ids"] == diff_ids, "OCI config differs from scan")
    for descriptor in manifest["layers"]:
        verify_blob(layout, descriptor)
    return digest, config, manifest, diff_ids


def fingerprint_layer(layout, manifest, diff_ids, evidence):
    layer = manifest["layers"][-1]
    path = verify_blob(layout, layer)
    entries = []
    # Hash names and serialized metadata, never export tar contents, link targets or paths.
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            metadata = {key: getattr(member, key) for key in
                        ("name", "linkname", "size", "mode", "uid", "gid", "uname", "gname",
                         "mtime", "devmajor", "devminor", "pax_headers")}
            metadata["type"] = member.type.hex()
            payload = None
            if member.isfile():
                with archive.extractfile(member) as stream:
                    payload = hashlib.file_digest(stream, "sha256").hexdigest()
            entries.append({
                "name_sha256": hashlib.sha256(member.name.encode("utf-8", "surrogateescape")).hexdigest(),
                "metadata_sha256": hashlib.sha256(json.dumps(metadata, sort_keys=True).encode()).hexdigest(),
                "payload_sha256": payload,
            })
    write_json(evidence / "final-layer-fingerprints.json", {
        "layer_digest": layer["digest"], "diff_id": diff_ids[-1], "members": entries})


def bind(layout, evidence):
    digest, config, manifest, diff_ids = verify_layout(layout, evidence)
    fingerprint_layer(layout, manifest, diff_ids, evidence)
    record = {
        "manifest_digest": digest, "config_digest": config,
        "qualification_commit": os.environ["GITHUB_SHA"], "run_id": int(os.environ["GITHUB_RUN_ID"]),
        "qualification_source_sha": SOURCE,
        "tag": "i24-" + digest.removeprefix("sha256:"),
        "registry": REGISTRY,
        "historical_r2_manifest": R2,
        "historical_r2_match": digest == R2,
        "exact_reproducibility": "pending_independent_control",
        "evidence_sha256": {name: sha256(evidence / name) for name in (*FILES, "final-layer-fingerprints.json")},
    }
    write_json(evidence / "candidate.json", record)
    print(digest)


def check_binding(evidence):
    candidate = read_json(evidence / "candidate.json")
    digest, config, _, _ = validate_evidence(evidence)
    require(candidate["manifest_digest"] == digest and candidate["config_digest"] == config
            and candidate["registry"] == REGISTRY and candidate["tag"] == "i24-" + digest[7:]
            and candidate["qualification_source_sha"] == SOURCE, "Candidate binding mismatch")
    expected_files = set(FILES) | {"final-layer-fingerprints.json"}
    require(set(candidate["evidence_sha256"]) == expected_files, "Evidence inventory mismatch")
    for name, expected_hash in candidate["evidence_sha256"].items():
        require(sha256(evidence / name) == expected_hash, f"Evidence hash mismatch: {name}")
    return candidate


def before_publish(layout, evidence):
    candidate = check_binding(evidence)
    digest, config, _, _ = verify_layout(layout, evidence)
    require(candidate["manifest_digest"] == digest and candidate["config_digest"] == config
            and candidate["qualification_commit"] == os.environ["GITHUB_SHA"]
            and candidate["run_id"] == int(os.environ["GITHUB_RUN_ID"]), "Wrong candidate or run")
    print(digest)


def consume(evidence, approved_digest, source_sha, run_id):
    candidate = check_binding(evidence)
    registry = read_json(evidence / "registry.json")
    require(candidate["manifest_digest"] == valid_digest(approved_digest)
            and candidate["qualification_commit"] == source_sha and candidate["run_id"] == int(run_id),
            "Operation approval and custody identity differ")
    require(registry["manifest_digest"] == approved_digest
            and registry["manifest_sha256"] == approved_digest[7:]
            and registry["registry"] == REGISTRY and registry["tag"] == candidate["tag"]
            and registry["visibility"] == "private" and registry["recovery_verified"] is True
            and registry["candidate_sha256"] == sha256(evidence / "candidate.json")
            and registry["run_id"] == int(run_id) and registry["commit"] == source_sha,
            "Private custody recovery not verified")
    original = read_json(evidence / "oci-integrity.json")
    recovered = read_json(evidence / "recovery" / "oci-integrity.json")
    require({k: v for k, v in original.items() if k != "index_digest"} ==
            {k: v for k, v in recovered.items() if k != "index_digest"}, "Recovered OCI differs")
    print(candidate["config_digest"])


if __name__ == "__main__":
    mode, *args = sys.argv[1:]
    if mode == "bind":
        bind(Path(args[0]), Path(args[1]))
    elif mode == "before-publish":
        before_publish(Path(args[0]), Path(args[1]))
    elif mode == "consume":
        consume(Path(args[0]), *args[1:])
    else:
        raise SystemExit("Expected bind, before-publish or consume")
