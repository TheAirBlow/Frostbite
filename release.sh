#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./release.sh <command> [image...]

  build     build images for this machine and load them into Docker as :dev
  check     go vet, go test and the frontend linter
  publish   check, build for amd64 and arm64, push to ghcr.io

Images default to all of them: panel web agent-{xray,singbox,edge,mtproto,turnable,naive,trojan,wireguard}

publish needs a clean tree. On a commit tagged v<VERSION> it pushes :X.Y.Z, :X.Y, :X and
:latest and creates the GitHub release. Anywhere else it pushes :edge and :sha-<commit>.

Environment:
  GITHUB_TOKEN   token with write:packages (plus repo for releases), also read from .env
  DOCKER         docker command, e.g. "sudo docker"
  PLATFORMS      publish platforms, default linux/amd64,linux/arm64
  SKIP_CHECKS=1  publish without running the checks
EOF
}

die() {
  echo "release: $*" >&2
  exit 1
}

cd "$(dirname "$(readlink -f "$0")")"
read -ra docker <<<"${DOCKER:-docker}"

remote=$(git remote get-url origin)
repo=${remote#*github.com[:/]}
repo=${repo%.git}
owner=${repo%/*}
revision=$(git rev-parse HEAD)
short=${revision::7}
version=$(tr -d '[:space:]' <VERSION)
dirty=$(git status --porcelain)

token() {
  local t=${GITHUB_TOKEN:-${GH_TOKEN:-}}
  if [[ -z $t && -f .env ]]; then
    t=$(sed -nE 's/^(export )?(GITHUB_TOKEN|GH_TOKEN)=//p' .env | tail -n1 | tr -d "\"' \r")
  fi
  [[ -n $t ]] || die "set GITHUB_TOKEN in the environment or in .env"
  printf '%s' "$t"
}

# api <curl args...>: GitHub REST call on this repository, the token stays out of the process list.
api() {
  local path=$1
  shift
  curl -sS -H @<(printf 'Authorization: Bearer %s\n' "$(token)") \
    -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$repo/$path" "$@"
}

bake() {
  "${docker[@]}" buildx bake -f docker-bake.hcl \
    --var "PREFIX=ghcr.io/${owner,,}/frostbite" \
    --var "REVISION=$revision" \
    --var "SOURCE=https://github.com/$repo" \
    "$@"
}

need_docker() {
  "${docker[@]}" info >/dev/null 2>&1 ||
    die "cannot reach Docker: start it, join the docker group, or set DOCKER=\"sudo docker\""
}

build() {
  need_docker
  bake --load --var "VERSION=$version-dev+$short${dirty:+-dirty}" --var TAGS=dev "$@"
}

check() {
  go vet ./...
  go test ./...
  (cd frontend && bun install --frozen-lockfile && bun run lint)
}

# Multi-platform builds need a docker-container builder and QEMU for the foreign architectures.
ensure_builder() {
  local platforms=$1 info p
  "${docker[@]}" buildx inspect frostbite >/dev/null 2>&1 ||
    "${docker[@]}" buildx create --name frostbite --driver docker-container >/dev/null
  info=$("${docker[@]}" buildx inspect --bootstrap frostbite)
  for p in ${platforms//,/ }; do
    grep -q "Platforms:.*$p" <<<"$info" || die "the builder cannot run $p, install emulation with:
  ${docker[*]} run --privileged --rm tonistiigi/binfmt --install ${p#linux/}
  ${docker[*]} buildx rm frostbite"
  done
}

publish() {
  local platforms=${PLATFORMS:-linux/amd64,linux/arm64}
  local tag release="" tags ver

  [[ -z $dirty ]] || die "the working tree has uncommitted changes"
  tag=$(git tag --points-at HEAD --list 'v*')
  if [[ -n $tag ]]; then
    [[ $tag == "v$version" ]] || die "HEAD is tagged $tag but VERSION says $version"
    git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null ||
      die "push the tag first: git push origin $tag"
    release=$tag
    ver=$version
    tags=$version
    if [[ $version != *-* ]]; then
      tags+=",latest,${version%.*}"
      [[ $version == 0.* ]] || tags+=",${version%%.*}"
    fi
  else
    ver=$version-dev+$short
    tags=edge,sha-$short
  fi

  token >/dev/null
  need_docker
  ensure_builder "$platforms"
  [[ ${SKIP_CHECKS:-} == 1 ]] || check
  token | "${docker[@]}" login ghcr.io -u "$owner" --password-stdin

  echo "publishing $ver as :${tags//,/ :}"
  bake --builder frostbite --push \
    --var "VERSION=$ver" --var "TAGS=$tags" --var "PLATFORMS=$platforms" "$@"

  # a release covers every image, so a partial publish does not create one
  if [[ -n $release && $# == 0 ]]; then
    if api "releases/tags/$release" -f -o /dev/null 2>/dev/null; then
      echo "GitHub release $release already exists"
    else
      api releases -f -o /dev/null \
        -d "{\"tag_name\":\"$release\",\"name\":\"$release\",\"generate_release_notes\":true}"
      echo "created GitHub release $release"
    fi
  fi
}

case ${1:-} in
  build | check | publish) "$@" ;;
  -h | --help | help) usage ;;
  *)
    usage >&2
    exit 1
    ;;
esac
