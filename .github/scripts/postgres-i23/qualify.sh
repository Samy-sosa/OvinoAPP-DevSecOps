#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d "$RUNNER_TEMP/postgres-i23.XXXXXX")
evidence="$RUNNER_TEMP/postgres-i23-evidence"
mkdir -p "$evidence" "$work/context/apks" "$work/tools"
stage=preflight
trap 'rc=$?; printf "stage=%s\nexit=%s\n" "$stage" "$rc" > "$evidence/status.txt"' EXIT
trap 'exit 124' TERM
printf 'stage=%s\n' "$stage" > "$evidence/status.txt"
cd "$work"

base=docker.io/library/postgres@sha256:f8268a942c5954345f4fdd8b424c2006f17a950e6c8124ece804ba525d06e54f
gosu_commit=29b939aa5bd4dc588af765b8248f6e39150d2565
epoch=1797897600

preflight() {
    free -m
    df -h "$work" /var/lib/docker
    awk '/MemAvailable:/ { exit !($2 >= 4194304) }' /proc/meminfo
    for directory in "$work" /var/lib/docker; do
        available=$(df -Pk "$directory" | awk 'NR == 2 {print $4}')
        [[ "$available" -ge 8388608 ]]
    done
}

download() {
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 2 --connect-timeout 15 --max-time 180 --output "$2" "$1"
}

checked_download() {
    download "$1" "$2"
    printf '%s  %s\n' "$3" "$2" | sha256sum -c -
    printf '%s  %s\n' "$3" "$(basename "$2")" >> "$evidence/materials.sha256"
}

{
    printf 'commit=%s\nbase=%s\nsource_date_epoch=%s\n' "$GITHUB_SHA" "$base" "$epoch"
    uname -m
    preflight
    docker version
    docker buildx version
} > "$evidence/runner.txt" 2>&1
[[ $(uname -m) == x86_64 ]]

stage=materials
docker buildx imagetools inspect --raw docker.io/library/postgres:18.7-alpine3.24 > official-index.json
current=$(jq -er '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest] | if length == 1 then .[0] else error("ambiguous amd64") end' official-index.json)
printf '%s\n' "$current" > "$evidence/official-amd64.txt"
[[ "$current" == "${base##*@}" ]] || { echo 'Official image changed; review before rebuilding.' >&2; exit 1; }
docker buildx imagetools inspect --raw "$base" > "$evidence/base-manifest.json"
docker buildx imagetools inspect --format '{{json .Image}}' "$base" > "$evidence/base-config.json"

alpine=https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64
checked_download "$alpine/busybox-1.37.0-r35.apk" context/apks/busybox-1.37.0-r35.apk \
    a3b1ce37f7196f6996a01815b530cbabbef2240880d453302b5a6e5bc9f24dc2
checked_download "$alpine/busybox-binsh-1.37.0-r35.apk" context/apks/busybox-binsh-1.37.0-r35.apk \
    be137b9cc3e728ce2535d1f32eaeb7700865e7595562c61a2962913e21bf7b6e
checked_download "$alpine/ssl_client-1.37.0-r35.apk" context/apks/ssl_client-1.37.0-r35.apk \
    80d68aab6e9dbab419e3c0b1db4ad09ba3bd383fcb70661508fc2f1a2625bbcf

checked_download https://go.dev/dl/go1.27.5.linux-amd64.tar.gz go.tar.gz \
    174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
tar -xzf go.tar.gz -C tools
export PATH="$work/tools/go/bin:$PATH"
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 GOTOOLCHAIN=local GOMAXPROCS=2
export GOENV=off GOWORK=off GOFLAGS='' GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPRIVATE='' GONOPROXY='' GONOSUMDB='' GOINSECURE=''
export GOMODCACHE="$work/gomod" GOCACHE="$work/gocache"
[[ $(go version) == 'go version go1.27.5 linux/amd64' ]]

git init -q gosu-source
git -C gosu-source fetch --depth=1 https://github.com/tianon/gosu.git refs/tags/1.20:refs/tags/1.20
[[ $(git -C gosu-source rev-parse 'refs/tags/1.20^{commit}') == "$gosu_commit" ]]
git -C gosu-source checkout --detach "$gosu_commit"
git -C gosu-source archive --format=tar "$gosu_commit" > gosu-source.tar
sha256sum gosu-source.tar >> "$evidence/materials.sha256"
# Go requires a three-component semver; add a local alias of the verified tag.
git -C gosu-source tag v1.20.0 "$gosu_commit"
printf 'upstream_tag=1.20\ncommit=%s\nlocal_semver_alias=v1.20.0\n' "$gosu_commit" > "$evidence/gosu-source.txt"
(
    cd gosu-source
    grep -Eq 'Version[[:space:]]*=[[:space:]]*"1\.20"' version.go
    cp go.mod go.sum "$evidence/"
    go mod download
    go mod verify | tee "$evidence/gosu-modules.txt"
    git diff --exit-code -- go.mod go.sum
    GOPROXY=off go build -mod=readonly -p 1 -trimpath -buildvcs=true -o "$work/context/gosu" .
    git diff --exit-code -- go.mod go.sum
)
go version -m context/gosu > "$evidence/gosu-buildinfo.txt"
grep -F 'go1.27.5' "$evidence/gosu-buildinfo.txt"
grep -Eq 'mod[[:space:]]+github.com/tianon/gosu[[:space:]]+v1\.20\.0([[:space:]]|$)' "$evidence/gosu-buildinfo.txt"
grep -F "vcs.revision=$gosu_commit" "$evidence/gosu-buildinfo.txt"
grep -F 'vcs.modified=false' "$evidence/gosu-buildinfo.txt"
file context/gosu | tee "$evidence/gosu-elf.txt"
grep -E 'ELF 64-bit.*x86-64.*statically linked' "$evidence/gosu-elf.txt"
(cd context && sha256sum gosu) >> "$evidence/materials.sha256"

stage=build
preflight >> "$evidence/runner.txt" 2>&1
# BuildKit v0.35.2, Linux amd64 manifest from the official Docker Hub repository.
builder_image=docker.io/moby/buildkit@sha256:8733a13224e377fe2559853a728b8fe73f07aa810a159bfd8120b0e83750c483
printf '%s\n' "$builder_image" > "$evidence/buildkit-image.txt"
printf '[worker.oci]\n  max-parallelism = 2\n' > buildkitd.toml
docker buildx create --name postgres-i23 --driver docker-container \
    --driver-opt "image=$builder_image" --buildkitd-config buildkitd.toml
docker buildx inspect postgres-i23 --bootstrap >> "$evidence/runner.txt"
cp "$script_dir/Dockerfile" context/Dockerfile
(cd context && sha256sum Dockerfile) >> "$evidence/materials.sha256"
docker buildx build --builder postgres-i23 --platform linux/amd64 --network none --progress plain \
    --no-cache --provenance=false --sbom=false --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --metadata-file "$evidence/build-metadata.json" \
    --output "type=oci,dest=$work/image.tar,rewrite-timestamp=true,compression=gzip" context \
    2>&1 | tee "$evidence/build.log"
sha256sum image.tar > "$evidence/oci-archive.sha256"
mkdir oci
tar -xf image.tar -C oci
python3 "$script_dir/verify.py" oci "$work/oci" "$evidence" "$work/context/gosu"
manifest=$(cat "$evidence/manifest-digest.txt")

stage=scanner
preflight >> "$evidence/runner.txt" 2>&1
checked_download https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64 tools/cosign \
    51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
chmod +x tools/cosign
trivy_archive=trivy_0.76.2_Linux-64bit.tar.gz
trivy_release=https://github.com/aquasecurity/trivy/releases/download/v0.76.2
checked_download "$trivy_release/$trivy_archive" "$trivy_archive" \
    bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
checked_download "$trivy_release/$trivy_archive.sigstore.json" "$trivy_archive.sigstore.json" \
    cb12a2b2801d871e1ee08720c3f22546fd40df818314769d9ea80707a31decb3
tools/cosign verify-blob "$trivy_archive" --bundle "$trivy_archive.sigstore.json" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.2 \
    > "$evidence/trivy-signature.txt" 2>&1
tar -xzf "$trivy_archive" -C tools trivy
tools/trivy --version | tee "$evidence/trivy-version.txt"
grep -Fx 'Version: 0.76.2' "$evidence/trivy-version.txt"
(cd tools && sha256sum trivy) >> "$evidence/materials.sha256"

stage=scan
printf '{}\n' > trivy.yaml
scan_status=0
tools/trivy --config trivy.yaml --cache-dir "$work/trivy-cache" image \
    --input "$work/oci@$manifest" --scanners vuln --pkg-types os,library \
    --severity HIGH,CRITICAL --ignore-unfixed=false --ignorefile /dev/null \
    --list-all-pkgs --parallel 2 --no-progress --timeout 8m --exit-code 1 \
    --format json --output "$evidence/trivy.json" || scan_status=$?
printf '%s\n' "$scan_status" > "$evidence/trivy-exit.txt"
cp "$work/trivy-cache/db/metadata.json" "$evidence/trivy-db.json"
(cd "$work/trivy-cache/db" && sha256sum trivy.db metadata.json) > "$evidence/trivy-db.sha256"
test -s "$evidence/trivy.json"
tools/trivy --config trivy.yaml convert --format cyclonedx --list-all-pkgs \
    --ignorefile /dev/null --output "$evidence/sbom.cdx.json" "$evidence/trivy.json"
stage=gate
python3 "$script_dir/verify.py" report "$evidence" "$manifest" "$scan_status"
[[ "$scan_status" == 0 ]]
stage=complete
