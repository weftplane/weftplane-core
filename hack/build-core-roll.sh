#!/usr/bin/env bash
# build-core-roll.sh — dev-roll image builder for weftplane-core.
#
# VENDORED-CONTEXT FLOW: the operator is a
# private direct dep since C-3, so the git-less docker builder cannot
# fetch it — `go mod vendor` runs on the HOST (where git and the
# user's 0600 credential file live) and the vendor/ tree ships in the
# build context; the Dockerfile builds with GOFLAGS=-mod=vendor and never
# touches the network.
#
# SECRETS: none inline, ever. The CA is referenced by PATH (CORE_ROLL_CA).
# If a registry-push variant is ever added, credentials also go via a
# 0600 file PATH env — never pasted into this script or the Dockerfile.
#
# Usage: hack/build-core-roll.sh <sha> [tag-suffix]
# Loads the image into kind cluster ${CLUSTER:-weftplane-dev}, digest-tags
# it in containerd, and prints IMAGE_DIGEST=... for the surgical
# `kubectl set image` leg. DOCKER_DEFAULT_PLATFORM is deliberately unset
# (the Mac default of amd64 would build the wrong arch).
set -euo pipefail

SHA=${1:?usage: build-core-roll.sh <sha> [tag-suffix]}
SUFFIX=${2:-roll}
REPO=$(cd "$(dirname "$0")/.." && pwd)
OUT=${TMPDIR:-/tmp}/wp-core-roll-$SHA-$$
CLUSTER=${CLUSTER:-weftplane-dev}
CA=${CORE_ROLL_CA:?CORE_ROLL_CA must point at the agent CA bundle (path only)}

cleanup() { rm -rf "$OUT"; }
trap cleanup EXIT

rm -rf "$OUT" && mkdir -p "$OUT"
git -C "$REPO" archive "$SHA" | tar -x -C "$OUT"

# The CA must be a certificate, not (say) the private key — a key path
# would be baked into the build context and the image trust store.
grep -q "BEGIN CERTIFICATE" "$CA" || {
	echo "CORE_ROLL_CA is not a PEM certificate: $CA" >&2
	exit 1
}
if grep -q "PRIVATE KEY" "$CA"; then
	echo "CORE_ROLL_CA contains a private key: $CA" >&2
	exit 1
fi
cp "$CA" "$OUT/ca.crt"

# Vendor skew guard: the vendor tree must be resolved from $SHA's own
# go.mod/go.sum — a host checkout that differs from $SHA would build
# $SHA's code against a silently different dependency graph.
git -C "$REPO" diff --quiet "$SHA" -- go.mod go.sum || {
	echo "host go.mod/go.sum differ from $SHA; commit or stash first" >&2
	exit 1
}

# Vendor on the host: the checkout has .git + credentials, the exported
# tree does not. Fall back to vendoring from the export itself.
(cd "$REPO" && go mod vendor -o "$OUT/vendor") || (cd "$OUT" && go mod vendor)

unset DOCKER_DEFAULT_PLATFORM
TAG="weftplane-dev/weftplane-core:$SUFFIX-$SHA"
docker build --platform linux/arm64 -f "$REPO/hack/Dockerfile.core-vendored" -t "$TAG" "$OUT"
# NOTE: {{.Id}} is the image CONFIG digest, not the OCI manifest digest.
# The ctr tag below resolves by name on the kind node, so the dev-roll is
# fine; a registry-push variant must publish/echo the MANIFEST digest.
ID=$(docker image inspect "$TAG" --format '{{.Id}}' | cut -d: -f2-)
kind load docker-image "$TAG" --name "$CLUSTER"
docker exec "$CLUSTER-control-plane" ctr -n k8s.io images tag \
	"docker.io/$TAG" "docker.io/weftplane-dev/weftplane-core@sha256:$ID"
echo "IMAGE_DIGEST=sha256:$ID"
