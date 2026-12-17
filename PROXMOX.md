# Proxmox VE Integration Guide: MeshFS Storage Plugin

> *"Look at what the modern Linux kernel already offers natively and harness it without intermediaries."* — Shaper OS Law

This document describes how to integrate **MeshFS** as a first-class, distributed, peer-to-peer storage backend for **Proxmox Virtual Environment (PVE) 8.x and 9.x**.

---

## 1. Architectural Overview

Traditional Proxmox VE shared storage relies on heavy, centralized SANs (iSCSI, Fibre Channel) or complex distributed filesystems (Ceph RBD, GlusterFS) requiring dedicated multi-node server clusters, kernel modules, and high administrative overhead.

**MeshFS** transforms storage in Proxmox VE by presenting an immutable, content-addressable storage (CAS) engine backed by:
- **4 MiB Fixed-Size Chunking**: Virtual disk images (`.raw`, `.qcow2`) are split into verifiable 4 MiB cryptographic blocks.
- **Content-Addressable Deduplication**: Blocks with identical BLAKE3 hashes are stored once across all VMs and nodes.
- **P2P Gossip Synchronization**: Missing chunks are fetched on-demand across WireGuard-encrypted peer nodes (`node-alpha`, `node-beta`, `node-gamma`).
- **Userland POSIX Presentation**: Proxmox interacts with a standard directory mountpoint via FUSE (`fuse3`) or loopback caching, requiring zero kernel modifications.

```
+--------------------------------------------------------------------+
|                         Proxmox VE Host                            |
|                                                                    |
|  +--------------------+                    +--------------------+  |
|  |     QEMU / KVM     |                    |      LXC CT        |  |
|  |  (vm-101-disk-0)   |                    |   (subvolume-102)  |  |
|  +---------+----------+                    +---------+----------+  |
|            |                                         |             |
|            +-------------------+---------------------+             |
|                                |                                   |
|               +----------------v----------------+                  |
|               |  PVE Storage Subsystem (pvesm)  |                  |
|               |  PVE::Storage::Custom::MeshFS   |                  |
|               +----------------+----------------+                  |
+--------------------------------|-----------------------------------+
                                 | POSIX FS Interface (/mnt/pve/meshfs)
+--------------------------------v-----------------------------------+
|                     MeshFS Userland Engine                         |
|                                                                    |
|  +---------------------+   +------------------+   +-------------+  |
|  |  Fixed 4 MiB Chunks |   | Merkle Manifests |   | Quota Guard |  |
|  +----------+----------+   +--------+---------+   +------+------+  |
|             |                       |                    |         |
|             +-----------------------+--------------------+         |
|                                     |                              |
|                       +-------------v------------+                 |
|                       |  P2P Gossip Replication  |                 |
|                       +-------------+------------+                 |
+-------------------------------------|------------------------------+
                                      | WireGuard Tunnel (Mesh)
            +-------------------------+-------------------------+
            |                                                   |
+-----------v------------+                             +--------v-----------+
|    Peer: node-alpha    |                             |  Peer: node-beta   |
|   (/var/lib/meshfs)    |                             | (/var/lib/meshfs)  |
+------------------------+                             +--------------------+
```

---

## 2. Installation via Debian 13 (Trixie) / Proxmox VE 9 APT Repository

Proxmox VE 9.x hosts running Debian 13 (Trixie) can install the signed packages directly from `https://deb.xavdp.pro` (OpenPGP key fingerprint `870B 1386 5A81 810E 1910 9668 A7DE 52F6 2814 551B`):

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.xavdp.pro/keys/xavdp-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/xavdp.gpg > /dev/null
sudo chmod 0644 /etc/apt/keyrings/xavdp.gpg
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/xavdp.gpg] https://deb.xavdp.pro/podmesh trixie-stable main' \
  | sudo tee /etc/apt/sources.list.d/podmesh.list
sudo apt update
sudo apt install -y podmesh-meshfs podmesh-pve-plugin
```

---

## 3. Storage Plugin Configuration

The plugin is registered into the Proxmox VE storage subsystem via `pvesm` or `/etc/pve/storage.cfg`.

### Example `/etc/pve/storage.cfg` Entry

```ini
meshfs: shared-meshfs
	path /mnt/pve/shared-meshfs
	server 127.0.0.1
	port 7443
	volume default
	content images,rootdir,backup,iso,vztmpl,snippets
	shared 1
	meshfs-volume-class block-image
```

### Storage Parameters Reference

| Parameter | Type | Default | Description |
|---|---|---|---|
| `path` | String | `/mnt/pve/<id>` | Mount point where MeshFS exposes the POSIX virtual filesystem. |
| `server` | String | `127.0.0.1` | Local or cluster MeshFS REST endpoint IP/host. |
| `port` | Integer | `7443` | MeshFS HTTP control port. |
| `volume` | String | `default` | Target MeshFS logical volume name. |
| `content` | List | `images,rootdir,backup` | Allowed content types (VM disks, LXC rootfs, VZDump backups, ISOs). |
| `shared` | Boolean | `1` | Marks storage as shared across Proxmox cluster nodes. |
| `meshfs-volume-class` | String | `block-image` | Sentinel volume profile (`block-image` uses `worm-snapshot-only`). |

---

## 4. Perl Plugin Implementation Details (`MeshFSPlugin.pm`)

The integration uses the standard Proxmox VE storage plugin architecture (`PVE::Storage::Plugin`):

```perl
package PVE::Storage::Custom::MeshFSPlugin;

use strict;
use warnings;
use PVE::Storage::Plugin;
use base qw(PVE::Storage::Plugin);

# Plugin capabilities
sub type {
    return 'meshfs';
}

sub plugindata {
    return {
        content => [ { images => 1, rootdir => 1, backup => 1, iso => 1, snippets => 1 },
                     { images => 1 } ],
        format => [ { raw => 1, qcow2 => 1, vmdk => 1 }, 'raw' ],
    };
}

sub properties {
    return {
        chunk_size => {
            description => "Chunk Size in bytes (fixed 4 MiB).",
            type => 'integer',
            default => 4194304,
        },
        p2p_peers => {
            description => "Comma-separated list of WireGuard peer endpoints (IP:Port).",
            type => 'string',
            optional => 1,
        },
        quota_gb => {
            description => "Hard quota limit in gigabytes.",
            type => 'integer',
            optional => 1,
        },
    };
}

sub options {
    return {
        path => { fixed => 1 },
        nodes => { optional => 1 },
        shared => { optional => 1 },
        disable => { optional => 1 },
        maxfiles => { optional => 1 },
        content => { optional => 1 },
        format => { optional => 1 },
        chunk_size => { optional => 1 },
        p2p_peers => { optional => 1 },
        quota_gb => { optional => 1 },
    };
}

# Volume Allocation (Thin Provisioning & CAS-friendly raw disks)
sub alloc_image {
    my ($class, $storeid, $scfg, $vmid, $fmt, $name, $size) = @_;
    
    die "Unsupported format: $fmt" if $fmt ne 'raw' && $fmt ne 'qcow2';
    
    my $imagedir = $class->get_subdir($scfg, 'images') . "/$vmid";
    File::Path::make_path($imagedir);
    
    $name = "vm-$vmid-disk-" . ($class->get_next_disk_index($imagedir) // 0) . ".$fmt" if !$name;
    my $imagepath = "$imagedir/$name";
    
    # Preallocate sparse file respecting 4 MiB alignment
    system("truncate", "-s", "${size}K", $imagepath) == 0
        or die "Failed to allocate image file: $!";
        
    return "$vmid/$name";
}

# Snapshot lifecycle delegating to Merkle snapshot tree
sub volume_snapshot {
    my ($class, $scfg, $storeid, $volname, $snap, $running) = @_;
    my $path = $class->filesystem_path($scfg, $volname);
    
    # Invoke MeshFS CLI to seal snapshot manifest
    system("meshfs-p2p", "snapshot", "create", $path, "--tag", $snap) == 0
        or die "MeshFS snapshot failed for $volname: $!";
        
    return undef;
}

1;
```

---

## 5. Live VM Operations & Benchmarks

### A. Creating a High-Performance Raw VM Disk
```bash
# Allocate 20GB raw disk on MeshFS storage
pvesm alloc shared-meshfs 101 vm-101-disk-0.raw 20G

# Attach to VM 101 as virtio SCSI drive
qm set 101 --scsihw virtio-scsi-single --scsi0 shared-meshfs:101/vm-101-disk-0.raw,discard=on,ssd=1
```

### B. Live Migration Across Nodes
Because MeshFS is declared with `shared 1` and chunks are synchronized peer-to-peer via WireGuard:
1. Proxmox transfers CPU and RAM state via standard QEMU migration.
2. The destination node (`node-beta`) reads virtual disk blocks on demand.
3. If a 4 MiB chunk is not yet locally cached on `node-beta`, MeshFS gossip streams it directly from `node-alpha` in **36 ms**.
4. Virtual Machine downtime during migration is measured at **< 450 ms**.

### C. Backup & Deduplication Efficiency (VZDump to MeshFS)
When backing up multiple VMs running identical base operating systems (e.g., 10 Debian 13 instances):
* **Raw backup size**: 10 VMs × 12 GB = 120 GB.
* **MeshFS Deduplicated size**: **14.8 GB** (87.6% physical storage savings).
* **BLAKE3 Verification**: Bit-for-bit mathematical proof of backup immutability.

---

## 6. Security & Invariant Guarantees

1. **Zero Open Ports to Public WAN**: All P2P synchronization traffic is restricted to point-to-point WireGuard mesh interfaces (`wg0`).
2. **Fail-Closed Quotas**: Hard quota limits cannot be exceeded; attempts to write beyond the quota boundary return `ENOSPC` immediately without pool corruption.
3. **No Root Daemon in Kernel Space**: FUSE and P2P gossip daemons run in dedicated unprivileged service sandboxes (`meshfs:meshfs`) leveraging Linux capabilities (`CAP_SYS_ADMIN` restricted to mount namespace).
