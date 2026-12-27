"""Static OCI integrity and Trivy qualification checks for I.2.3."""

import gzip
import hashlib
import json
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path


EXPECTED_PACKAGES = {
    "busybox": "1.37.0-r35",
    "busybox-binsh": "1.37.0-r35",
    "ssl_client": "1.37.0-r35",
    "libcrypto3": "3.5.10-r0",
    "libssl3": "3.5.10-r0",
    "libxml2": "2.13.9-r5",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_blob(layout, descriptor):
    algorithm, digest = descriptor["digest"].split(":", 1)
    require(algorithm == "sha256" and len(digest) == 64, "Invalid OCI digest")
    require(all(c in "0123456789abcdef" for c in digest), "Invalid OCI digest")
    path = layout / "blobs" / algorithm / digest
    require(path.stat().st_size == descriptor["size"], f"OCI size mismatch: {digest}")
    require(sha256(path) == digest, f"OCI digest mismatch: {digest}")
    return path


def verify_oci(layout, evidence, gosu):
    base_manifest_bytes = (evidence / "base-manifest.json").read_bytes()
    expected_base = "f8268a942c5954345f4fdd8b424c2006f17a950e6c8124ece804ba525d06e54f"
    # Some CLI versions append a line break when printing --raw.
    if hashlib.sha256(base_manifest_bytes).hexdigest() != expected_base:
        base_manifest_bytes = base_manifest_bytes.removesuffix(b"\n")
    require(hashlib.sha256(base_manifest_bytes).hexdigest() == expected_base, "Base manifest mismatch")
    index_path = layout / "index.json"
    descriptors = read_json(index_path)["manifests"]
    require(len(descriptors) == 1, "Expected exactly one image manifest")
    descriptor = descriptors[0]
    manifest_path = verify_blob(layout, descriptor)
    manifest = read_json(manifest_path)
    config_path = verify_blob(layout, manifest["config"])
    config = read_json(config_path)
    base = read_json(evidence / "base-config.json")
    require(config["architecture"] == "amd64" and config["os"] == "linux", "Wrong platform")
    require(base["architecture"] == "amd64" and base["os"] == "linux", "Wrong base platform")
    # Docker/OCI may omit empty fields. Compare execution-relevant values explicitly.
    fields = ("Entrypoint", "Cmd", "Env", "User", "WorkingDir", "ExposedPorts",
              "Volumes", "StopSignal", "Healthcheck", "Shell", "Labels", "OnBuild")
    for field in fields:
        require(config["config"].get(field) == base["config"].get(field),
                f"Runtime metadata changed: {field}")
    require("PG_VERSION=18.7" in config["config"]["Env"], "Wrong PostgreSQL version")
    diff_ids = config["rootfs"]["diff_ids"]
    base_diff_ids = base["rootfs"]["diff_ids"]
    require(diff_ids[:-1] == base_diff_ids, "Base filesystem layers changed")
    require(len(manifest["layers"]) == len(diff_ids), "Layer count mismatch")
    for layer, diff_id in zip(manifest["layers"], diff_ids):
        path = verify_blob(layout, layer)
        require(layer["mediaType"].endswith("+gzip"), "Expected gzip-compressed layer")
        with gzip.open(path, "rb") as stream:
            actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == diff_id, "Uncompressed layer digest mismatch")

    # One RUN layer adds gosu and the three signed APK updates. Inspect without extraction/execution.
    with tarfile.open(path, "r:gz") as layer:
        matches = [member for member in layer.getmembers()
                   if member.name.removeprefix("./") == "usr/local/bin/gosu"]
        require(len(matches) == 1 and matches[0].isfile(), "Missing replacement gosu")
        member = matches[0]
        require((member.uid, member.gid, member.mode) == (0, 0, 0o755), "Wrong gosu permissions")
        with layer.extractfile(member) as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == sha256(gosu),
                    "gosu binary differs from verified build")

    metadata = read_json(evidence / "build-metadata.json")
    index_digest = "sha256:" + sha256(index_path)
    require(metadata["containerimage.digest"] in (descriptor["digest"], index_digest),
            "BuildKit digest does not match OCI export")
    (evidence / "manifest-digest.txt").write_text(descriptor["digest"] + "\n", encoding="utf-8")
    write_json(evidence / "oci-integrity.json", {
        "index_digest": index_digest,
        "manifest": manifest,
        "manifest_digest": descriptor["digest"],
        "config_digest": manifest["config"]["digest"],
        "base_manifest_digest": "sha256:" + expected_base,
        "base_layer_count": len(base_diff_ids),
        "runtime_config": config["config"],
        "gosu_sha256": sha256(gosu),
        "gosu_uid_gid_mode": "0:0:0755",
    })


def verify_report(evidence, manifest, scan_status):
    report = read_json(evidence / "trivy.json")
    db = read_json(evidence / "trivy-db.json")
    now = datetime.now(timezone.utc)
    updated = datetime.fromisoformat(db["UpdatedAt"].replace("Z", "+00:00"))
    next_update = datetime.fromisoformat(db["NextUpdate"].replace("Z", "+00:00"))
    require(db["Version"] == 2 and updated <= now < next_update, "Trivy database is not current")
    results = report["Results"]
    alpine = [result for result in results if result["Type"] == "alpine"]
    gosu = [result for result in results if result["Type"] == "gobinary"
            and result["Target"].removeprefix("/") == "usr/local/bin/gosu"]
    require(len(alpine) == 1 and len(gosu) == 1, "Missing Alpine or gosu inventory")
    packages = {package["Name"]: package["Version"] for package in alpine[0]["Packages"]}
    for name, version in EXPECTED_PACKAGES.items():
        require(packages.get(name) == version, f"Unexpected version for {name}")
    go_packages = {package["Name"]: package["Version"] for package in gosu[0]["Packages"]}
    require(go_packages.get("stdlib", "").removeprefix("v").removeprefix("go") == "1.27.5",
            "Trivy did not identify the corrected Go standard library")
    sbom = read_json(evidence / "sbom.cdx.json")
    require(sbom["bomFormat"] == "CycloneDX" and sbom["components"], "Missing SBOM components")
    sbom_names = {component["name"] for component in sbom["components"]}
    require(EXPECTED_PACKAGES.keys() <= sbom_names, "Incomplete SBOM")

    findings = []
    for result in results:
        for vulnerability in result.get("Vulnerabilities") or []:
            name = vulnerability["PkgName"]
            if result is gosu[0] and name == "stdlib":
                name = "gosu:stdlib"
            findings.append((name, vulnerability["VulnerabilityID"], vulnerability["Severity"]))
    require(all(severity in ("HIGH", "CRITICAL") for _, _, severity in findings), "Unexpected severity")
    write_json(evidence / "qualification.json", {
        "manifest_digest": manifest,
        "trivy_exit": scan_status,
        "high": sum(severity == "HIGH" for _, _, severity in findings),
        "critical": sum(severity == "CRITICAL" for _, _, severity in findings),
        "high_critical_findings": sorted(findings),
        "expected_package_versions": EXPECTED_PACKAGES,
        "gosu_go_packages": go_packages,
        "sbom_component_count": len(sbom["components"]),
    })
    require(scan_status == 0 and not findings, "Qualification failed: Trivy error or HIGH/CRITICAL findings")


if __name__ == "__main__":
    if sys.argv[1] == "oci":
        verify_oci(*(Path(argument) for argument in sys.argv[2:]))
    elif sys.argv[1] == "report":
        verify_report(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
    else:
        raise ValueError("Expected oci or report")
