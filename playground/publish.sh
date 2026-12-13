#!/usr/bin/env bash
# Build the veilid-vnet image, push it, pin it by digest in playground/manifest.yaml, and create
# or update the playground. This pushes an image and changes a playground, so it only ever runs
# by hand.
#
# Every run publishes a new version: one above the highest vN found in git tags, the manifest
# and the registry, or v1 if there is none. The first run creates the playground, and records
# the name the platform registers (with its suffix) in the manifest. Later runs update it.
#
# veilid-server and veilid-cli come from their own image, ghcr.io/lpmi-13/veilid-bin:<commit>
# (playground/veilid.Dockerfile). The script builds and pushes it only when the registry
# doesn't have that commit yet, which takes about 14 minutes. That package can stay private:
# only this build reads it.
#
# usage: playground/publish.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="lpmi-13/veilid-vnet-rootfs"
image="ghcr.io/$repo"
manifest="playground/manifest.yaml"
next="$(mktemp --suffix=.yaml)"
anonymous="$(mktemp -d)"
trap 'rm -rf "$next" "$anonymous"' EXIT
cd "$root"

highest=0
consider() {
  local n
  for n in "$@"; do
    [[ $n =~ ^v([0-9]+)$ ]] && ((BASH_REMATCH[1] > highest)) && highest=${BASH_REMATCH[1]}
  done
  return 0
}
consider $(git tag --list 'v*' 2>/dev/null)
consider $(grep -o "oci://$image:v[0-9]*" "$manifest" | sed 's/.*://')
# A public package lists its tags anonymously. Before the first push, there are none.
if token="$(curl -fsS "https://ghcr.io/token?scope=repository:$repo:pull" 2>/dev/null | jq -r .token)" &&
  tags="$(curl -fsS -H "Authorization: Bearer $token" "https://ghcr.io/v2/$repo/tags/list" 2>/dev/null)"; then
  consider $(jq -r '.tags[]?' <<<"$tags")
fi
tag="v$((highest + 1))"
echo "publishing $image:$tag"

# Files keep their modes in the image: nothing in it should be writable by group or others.
chmod -R go-w cmd internal dissector docs playground go.mod

commit="$(sed -nE 's/^ARG VEILID_COMMIT=([0-9a-f]{40})$/\1/p' playground/veilid.Dockerfile)"
[[ -n $commit ]] || { echo "no VEILID_COMMIT in playground/veilid.Dockerfile" >&2; exit 1; }
veilid="ghcr.io/lpmi-13/veilid-bin:${commit:0:12}"
if ! docker buildx imagetools inspect "$veilid" >/dev/null 2>&1; then
  echo "building $veilid (Veilid at $commit), once for this commit"
  docker buildx build --platform linux/amd64 -f playground/veilid.Dockerfile -t "$veilid" --push .
fi
veilid_digest="$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$veilid")"

docker buildx build --platform linux/amd64 -f playground/Dockerfile \
  --build-arg "VEILID_IMAGE=$veilid@$veilid_digest" \
  --build-arg "VNET_VERSION=$tag" -t "$image:$tag" --push .

# The platform pulls anonymously, and a new ghcr package starts out private. Reading the digest
# with no credentials checks that, and the manifest records what this run pushed.
if ! digest="$(DOCKER_CONFIG="$anonymous" docker buildx imagetools inspect \
  --format '{{.Manifest.Digest}}' "$image:$tag" 2>/dev/null)"; then
  echo "the package is not public yet. Change its visibility, then run this again:" >&2
  echo "  https://github.com/users/lpmi-13/packages/container/veilid-vnet-rootfs/settings" >&2
  exit 1
fi
echo "pushed $image:$tag@$digest"

# The manifest changes only after the platform accepts it, so a failed run can be repeated.
sed -E "s#oci://$image:[^[:space:]]+#oci://$image:$tag@$digest#" "$manifest" >"$next"
name="$(sed -nE 's/^name: *//p' "$manifest")"
if [[ $name == veilid-vnet ]]; then
  # labctl adds an id to the name it is given, and later updates need the full name.
  name="$(labctl playground create veilid-vnet --base flexbox -f "$next" --quiet)"
  sed -i -E "s/^name: .*/name: $name/" "$next"
else
  labctl playground update "$name" -f "$next"
fi
cp "$next" "$manifest"

echo "published $name with $image:$tag"
echo "start it with: labctl playground start $name"
