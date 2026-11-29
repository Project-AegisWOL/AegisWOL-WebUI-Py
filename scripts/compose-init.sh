#!/usr/bin/env bash
# Prepare the private config bind mount used by docker-compose.yml.
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."
config_file="config.yaml"

if [[ ! -f "$config_file" ]]; then
    install -m 0600 config.example.yaml "$config_file"
    echo "created $config_file"
fi

# The app only accepts 0600/0400. After the first run this file is owned by
# UID 10001, so only fix the mode when it actually drifted.
mode=$(stat -c '%a' "$config_file")
if [[ $mode != 600 && $mode != 400 ]]; then
    chmod 0600 "$config_file" || {
        echo "cannot fix permissions on $config_file; re-run with sudo" >&2
        exit 1
    }
fi

# Fix ownership from inside the image so rootless / UID-remapped Docker works.
# The image runs as 10001, same as the AegisWOL Server image. The service mounts
# config.yaml read-only, so this one-off run uses a separate writable mount
# instead of loosening the runtime mount.
# cap_drop: ALL leaves this run with no capabilities. CAP_CHOWN performs the
# chown; CAP_DAC_READ_SEARCH is required on rootful dockerd (CI runners) to
# traverse the 0600 bind mount owned by the invoking host user. Rootless hides
# this locally because container root maps back to that host user.
docker compose run --rm --user root --cap-add CHOWN --cap-add DAC_READ_SEARCH \
    -v "$PWD/$config_file:/mnt/aegiswol-webui-config.yaml:rw" \
    --entrypoint chown aegiswol-webui \
    -R 10001:10001 /mnt/aegiswol-webui-config.yaml /var/lib/aegiswol-webui

echo
echo "Next steps:"
echo "  edit config.yaml (at minimum server.public_base_url)"
echo "  docker compose up -d --build"
echo "  # deploy the host nginx reverse proxy, then create the admin at /setup"
