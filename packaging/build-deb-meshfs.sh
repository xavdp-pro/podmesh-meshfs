#!/usr/bin/env bash
# =============================================================================
# PodMesh MeshFS v2.13.0 — Debian 13 (Trixie) Package Builder
# Hardened under Claude Fable 5.1 & GPT-6 Astra Counter-Reviews:
#  - Enforces 0755 on ./ and OS directories; 0700 on /etc/meshfs & /var/lib/meshfs
#  - Debian 13 usrmerge compliance (/usr/lib/systemd/system/meshfs.service)
#  - Ships both /usr/bin/meshfs (Pure Rust) and /usr/bin/meshfs-p2p
#  - Protects /etc/meshfs/config.json in DEBIAN/conffiles
#  - Clean FUSE unmount in prerm and reproducible build via SOURCE_DATE_EPOCH
# =============================================================================
set -euo pipefail
umask 0022

PKG_NAME="podmesh-meshfs"
PKG_VERSION="2.13.0"
PKG_ARCH="amd64"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$(mktemp -d /tmp/build-${PKG_NAME}.XXXXXX)"
DIST_DIR="${ROOT_DIR}/dist"
RUST_BIN="${ROOT_DIR}/target/release/meshfs"

echo "=== [MeshFS] Packaging Debian 13 (Trixie): ${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.deb ==="

if true; then
    echo "Compiling release binary for MeshFS v${PKG_VERSION}..."
    cargo build --release --manifest-path "${ROOT_DIR}/Cargo.toml"
fi

trap 'rm -rf "${BUILD_DIR}"' EXIT

chmod 0755 "${BUILD_DIR}"
mkdir -p -m 0755 "${BUILD_DIR}/DEBIAN"
mkdir -p -m 0755 "${BUILD_DIR}/usr" "${BUILD_DIR}/usr/bin" "${BUILD_DIR}/usr/lib" \
  "${BUILD_DIR}/usr/lib/systemd" "${BUILD_DIR}/usr/lib/systemd/system"
mkdir -p -m 0755 "${BUILD_DIR}/etc" "${BUILD_DIR}/etc/logrotate.d" "${BUILD_DIR}/etc/systemd" "${BUILD_DIR}/etc/systemd/journald.conf.d" "${BUILD_DIR}/var" "${BUILD_DIR}/var/lib" "${BUILD_DIR}/var/log" "${BUILD_DIR}/var/log/meshfs"
mkdir -p -m 0700 "${BUILD_DIR}/etc/meshfs" "${BUILD_DIR}/etc/meshfs/instances"
mkdir -p -m 0700 "${BUILD_DIR}/var/lib/meshfs"
mkdir -p -m 0700 "${BUILD_DIR}/var/lib/meshfs/chunks"
mkdir -p -m 0700 "${BUILD_DIR}/var/lib/meshfs/meta"
mkdir -p -m 0700 "${BUILD_DIR}/var/lib/meshfs/volumes"
mkdir -p -m 0700 "${BUILD_DIR}/var/lib/meshfs/mounts"
mkdir -p "${DIST_DIR}"

# 1. Install binaries (/usr/bin/meshfs + /usr/bin/b3sum + /usr/bin/meshfs-p2p)
install -m 0755 "${RUST_BIN}" "${BUILD_DIR}/usr/bin/meshfs"
if [ -f "${ROOT_DIR}/target/release/b3sum" ]; then
    install -m 0755 "${ROOT_DIR}/target/release/b3sum" "${BUILD_DIR}/usr/bin/b3sum"
fi
if [ -f "${ROOT_DIR}/bin/meshfs-p2p" ]; then
    install -m 0755 "${ROOT_DIR}/bin/meshfs-p2p" "${BUILD_DIR}/usr/bin/meshfs-p2p"
fi

# 2. Default configuration (/etc/meshfs/config.json)
cat << 'EOF' > "${BUILD_DIR}/etc/meshfs/config.json"
{
  "version": "2.13.0",
  "clusterName": "meshfs-cluster",
  "port": 7443,
  "dataDir": "/var/lib/meshfs",
  "chunkSizeMb": 4,
  "socket": "/var/lib/meshfs/meshfs.sock",
  "standalone": true,
  "requiresPodmesh": false
}
EOF
chmod 0600 "${BUILD_DIR}/etc/meshfs/config.json"

# 3. DEBIAN/conffiles
cat << 'EOF' > "${BUILD_DIR}/DEBIAN/conffiles"
/etc/meshfs/config.json
/etc/logrotate.d/podmesh-meshfs
/etc/systemd/journald.conf.d/meshfs-retention.conf
EOF
chmod 0644 "${BUILD_DIR}/DEBIAN/conffiles"

# 3b. Logrotate & systemd-journald retention drop-ins
cat << 'EOF' > "${BUILD_DIR}/etc/logrotate.d/podmesh-meshfs"
/var/log/meshfs/*.log /var/lib/meshfs/*.log /var/lib/meshfs/raft/*.log {
    daily
    rotate 7
    maxsize 50M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
cat << 'EOF' > "${BUILD_DIR}/etc/systemd/journald.conf.d/meshfs-retention.conf"
[Journal]
SystemMaxUse=200M
SystemKeepFree=1G
SystemMaxFileSize=32M
MaxRetentionSec=14day
Compress=yes
EOF
chmod 0644 "${BUILD_DIR}/etc/logrotate.d/podmesh-meshfs" "${BUILD_DIR}/etc/systemd/journald.conf.d/meshfs-retention.conf"

# 4. Debian 13 usrmerge systemd unit (/usr/lib/systemd/system/meshfs.service)
cat << 'EOF' > "${BUILD_DIR}/usr/lib/systemd/system/meshfs.service"
[Unit]
Description=PodMesh MeshFS Pure Rust 4 MiB CAS Distributed Filesystem Daemon (v2.13.0)
After=network-online.target local-fs.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
UMask=0077
StateDirectory=meshfs
StateDirectoryMode=0700
ConfigurationDirectory=meshfs
ConfigurationDirectoryMode=0700
ExecStart=/usr/bin/meshfs daemon --port 7443 --data-dir /var/lib/meshfs --socket /var/lib/meshfs/meshfs.sock
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${BUILD_DIR}/usr/lib/systemd/system/meshfs.service"

# 4b. Multi-instance systemd template (/usr/lib/systemd/system/meshfs@.service)
cat << 'EOF' > "${BUILD_DIR}/usr/lib/systemd/system/meshfs@.service"
[Unit]
Description=PodMesh MeshFS Pure Rust 4 MiB CAS Distributed Filesystem Instance (%i, v2.13.0)
After=network-online.target local-fs.target
Wants=network-online.target
ConditionPathExists=/etc/meshfs/instances/%i.env

[Service]
Type=simple
User=root
Group=root
UMask=0077
Environment=MESHFS_PORT=7445
Environment=MESHFS_DATA_DIR=/var/lib/meshfs-%i
Environment=MESHFS_SOCKET=/var/lib/meshfs-%i/meshfs.sock
Environment=MESHFS_DISABLE_DOCKER_PLUGIN=true
Environment=MESHFS_EXTRA_ARGS=
EnvironmentFile=/etc/meshfs/instances/%i.env
ExecStartPre=/usr/bin/install -d -m 0700 -o root -g root -- ${MESHFS_DATA_DIR}
ExecStart=/usr/bin/meshfs daemon --port ${MESHFS_PORT} --data-dir ${MESHFS_DATA_DIR} --socket ${MESHFS_SOCKET} $MESHFS_EXTRA_ARGS
Restart=on-failure
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${BUILD_DIR}/usr/lib/systemd/system/meshfs@.service"

INSTALLED_SIZE="$(du -sk "${BUILD_DIR}" | awk '{print $1}')"

# 5. DEBIAN/control
cat << EOF > "${BUILD_DIR}/DEBIAN/control"
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Section: admin
Priority: optional
Architecture: ${PKG_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6 (>= 2.36), systemd, fuse3
Recommends: podmesh-pve-plugin (>= 2.5.3), python3
Maintainer: Xavier DP <xavier@xavdp.pro>
Homepage: https://meshfs.xavdp.pro
Description: PodMesh MeshFS — Pure Rust 4 MiB CAS Distributed Filesystem (v2.13.0)
 Ultra-lightweight distributed and peer-to-peer filesystem operating seamlessly
 from 1 standalone node up to N-node clusters. Features 4 MiB BLAKE3 Content
 Addressable Storage (CAS), Merkle Copy-on-Write snapshots, Unix Domain Socket
 IPC, FUSE POSIX mounting, and Zero-Transit synergy with PodMesh Backup Server.
EOF
chmod 0644 "${BUILD_DIR}/DEBIAN/control"

# 6. DEBIAN/postinst
cat << 'EOF' > "${BUILD_DIR}/DEBIAN/postinst"
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "configure" ]; then
    OLD_VERSION="${2:-}"
    install -d -m 0700 -o root -g root /etc/meshfs /etc/meshfs/instances /var/lib/meshfs /var/lib/meshfs/chunks /var/lib/meshfs/meta /var/lib/meshfs/volumes /var/lib/meshfs/mounts
    install -d -m 0755 -o root -g root /run/docker/plugins /etc/docker/plugins
    if [ -f /etc/meshfs/config.json ]; then
        chmod 0600 /etc/meshfs/config.json
        chown root:root /etc/meshfs/config.json
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        if [ -z "${OLD_VERSION}" ]; then
            # Fresh install: enable default meshfs.service unless masked or templated instances are already active.
            ACTIVE_TEMPLATES="$(systemctl list-units --type=service --state=active,activating --no-legend --plain 'meshfs@*.service' 2>/dev/null | awk '{print $1}' || true)"
            UNIT_STATE="$(systemctl is-enabled meshfs.service 2>/dev/null || true)"
            if [ "${UNIT_STATE}" != "masked" ] && [ "${UNIT_STATE}" != "masked-runtime" ] && [ -z "${ACTIVE_TEMPLATES}" ]; then
                systemctl enable meshfs.service
                systemctl restart meshfs.service
                echo "[MeshFS] Service meshfs.service (v2.13.0) enabled and started on :7443 + /var/lib/meshfs/meshfs.sock."
            fi
        else
            # Upgrade: never enable/start stopped or disabled units; try-restart only validated active MeshFS units.
            declare -A SEEN_UNITS=()
            declare -a UNITS_TO_RESTART=()
            add_unit_if_active() {
                local u="$1"
                if [[ ! "${u}" =~ ^[A-Za-z0-9_.@-]+\.service$ ]]; then
                    echo "[MeshFS] Skipping invalid unit entry: ${u}" >&2
                    return 0
                fi
                if [ -z "${SEEN_UNITS[${u}]+x}" ] && systemctl is-active --quiet "${u}" 2>/dev/null; then
                    SEEN_UNITS["${u}"]=1
                    UNITS_TO_RESTART+=("${u}")
                fi
            }
            add_unit_if_active "meshfs.service"
            while IFS= read -r u; do
                [ -n "${u}" ] && add_unit_if_active "${u}"
            done < <(systemctl list-units --type=service --state=active,activating --no-legend --plain 'meshfs@*.service' 2>/dev/null | awk '{print $1}' || true)
            if [ -f /etc/meshfs/managed-units.list ]; then
                while IFS= read -r line; do
                    u="$(printf '%s' "${line}" | sed 's/#.*//; s/^[[:space:]]*//; s/[[:space:]]*$//')"
                    [ -n "${u}" ] && add_unit_if_active "${u}"
                done < /etc/meshfs/managed-units.list
            else
                echo "[MeshFS] Note: /etc/meshfs/managed-units.list not present; any legacy custom units must be restarted manually or listed there."
            fi
            for u in "${UNITS_TO_RESTART[@]}"; do
                echo "[MeshFS] Upgrade (v2.13.0): restarting active unit ${u}..."
                systemctl try-restart "${u}"
            done
        fi
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/postinst"

# 7. DEBIAN/prerm
cat << 'EOF' > "${BUILD_DIR}/DEBIAN/prerm"
#!/usr/bin/env bash
set -e
if [ "${1:-}" = "remove" ]; then
    if command -v fusermount3 >/dev/null 2>&1; then
        fusermount3 -uz /mnt/meshfs 2>/dev/null || true
    fi
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop meshfs.service 2>/dev/null || true
        systemctl disable meshfs.service 2>/dev/null || true
    fi
    rm -f /var/lib/meshfs/meshfs.sock /run/docker/plugins/meshfs.sock 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/prerm"

# 8. DEBIAN/postrm (Storage Safety First: never delete /var/lib/meshfs CAS chunks)
cat << 'EOF' > "${BUILD_DIR}/DEBIAN/postrm"
#!/usr/bin/env bash
set -e
if [ "${1:-}" = "remove" ] || [ "${1:-}" = "purge" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload 2>/dev/null || true
    fi
fi
if [ "${1:-}" = "purge" ]; then
    rm -f /etc/meshfs/config.json 2>/dev/null || true
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/postrm"

# 9. Reproducible build timestamp & permission gate
if git -C "${ROOT_DIR}" rev-parse HEAD >/dev/null 2>&1; then
    export SOURCE_DATE_EPOCH="$(git -C "${ROOT_DIR}" log -1 --format=%ct)"
else
    export SOURCE_DATE_EPOCH="1793100000"
fi
find "${BUILD_DIR}" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

DEB_OUT="${DIST_DIR}/${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "${BUILD_DIR}" "${DEB_OUT}"

ROOT_PERM="$(dpkg-deb -c "${DEB_OUT}" | awk '$6 == "./" {print $1}')"
if [ "${ROOT_PERM}" != "drwxr-xr-x" ]; then
    echo "FATAL [Invariant Breach]: ${DEB_OUT} root dir is ${ROOT_PERM}" >&2
    exit 1
fi

sha256sum "${DEB_OUT}" > "${DIST_DIR}/SHA256SUMS"
echo "[MeshFS] Debian 13 package built & verified: ${DEB_OUT}"
cat "${DIST_DIR}/SHA256SUMS"
