#!/bin/bash
# Build a self-contained install script for deploying tempib to the Pi.
# Run this in WSL. It produces install-on-pi.sh, which you transfer to the Pi
# and run as root:  bash install-on-pi.sh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$PROJECT_DIR/tempib"
BUILD_DIR="$(mktemp -d)"

# Clean package source
cp -r "$SRC_DIR" "$BUILD_DIR/tempib"
cd "$BUILD_DIR/tempib"
find . -name '*:Zone.Identifier' -delete
rm -rf __pycache__ config.json state.json

# Build tarball
cd "$BUILD_DIR"
tar czf tempib-deploy.tar.gz tempib

# Build self-extracting install script
INSTALL_SCRIPT="$PROJECT_DIR/install-on-pi.sh"
{
  cat <<'HEADER'
#!/bin/bash
# Self-contained Tem-pi-B deployment script.
# Run as root on the Pi. Preserves existing config.json and state.json.
set -euo pipefail

echo "==> Stopping tempstation service"
systemctl stop tempstation || true

echo "==> Extracting update"
cd /tmp
base64 -d <<'EOF' | tar xzf -
HEADER

  base64 tempib-deploy.tar.gz

  cat <<'FOOTER'
EOF

BACKUP_SUFFIX="$(date +%Y%m%d%H%M%S)"
if [ -d /opt/tempstation ]; then
  echo "==> Backing up existing /opt/tempstation"
  mv /opt/tempstation "/opt/tempstation.bak.$BACKUP_SUFFIX"
fi

mv /tmp/tempib /opt/tempstation

# Preserve existing runtime files if a backup exists
BACKUP_DIR="/opt/tempstation.bak.$BACKUP_SUFFIX"
if [ -d "$BACKUP_DIR" ]; then
  [ -f "$BACKUP_DIR/config.json" ] && cp "$BACKUP_DIR/config.json" /opt/tempstation/config.json
  [ -f "$BACKUP_DIR/state.json" ] && cp "$BACKUP_DIR/state.json" /opt/tempstation/state.json
fi

# Ensure config.json exists
if [ ! -f /opt/tempstation/config.json ]; then
  echo "==> Creating config.json from example"
  cp /opt/tempstation/config.example.json /opt/tempstation/config.json
fi

echo "==> Reloading systemd and starting service"
systemctl daemon-reload
systemctl start tempstation
systemctl enable tempstation

echo "==> Deployment complete"
systemctl status tempstation --no-pager
FOOTER
} > "$INSTALL_SCRIPT"

chmod +x "$INSTALL_SCRIPT"
rm -rf "$BUILD_DIR"

echo "Built: $INSTALL_SCRIPT"
echo "Transfer this file to the Pi and run as root:  bash install-on-pi.sh"
