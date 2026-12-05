#!/bin/sh
# Run alien-hunt (or any command) in a Python 3.12 container on a Podman machine, without installing anything on the
# host. The confirmation containers are siblings, started through the machine's own socket. The repository is mounted
# at the same absolute path inside and outside, because the machine resolves every `-v` path itself.
#   scripts/ah-container.sh alien-hunt pool --local tests/fixtures/samplelib
#   scripts/ah-container.sh python -m pytest
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd -P)
sock=${AH_PODMAN_SOCK:-$(podman info --format '{{.Host.RemoteSocket.Path}}' | sed 's|^unix://||')}
image=${AH_RUNNER_IMAGE:-localhost/alien-hunt-runner}
if ! podman image exists "$image"; then
  podman build -t "$image" -f "$repo/container/Containerfile" "$repo/container"
fi
mkdir -p "$repo/local/tmp"
exec podman run --rm -i ${AH_TTY:+-t} --security-opt label=disable \
  -v "$sock:/run/podman.sock" -e CONTAINER_HOST=unix:///run/podman.sock \
  -v "$repo:$repo" -w "$repo" \
  -e PYTEST_ADDOPTS="--basetemp=$repo/local/tmp/pytest" \
  -e ALIEN_HUNT_API_KEY -e ALIEN_HUNT_EMBED_KEY \
  -e PATH="$repo/local/venv/bin:/usr/local/bin:/usr/bin:/bin" \
  "$image" sh -c '
    if [ ! -x local/venv/bin/alien-hunt ]; then
      python -m venv local/venv && local/venv/bin/pip install -q -e ".[test]" >&2
    fi
    exec "$@"' sh "$@"
