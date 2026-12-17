# Examples — legacy status

`meshfs_crypto_proof.py` is a historical **v2.4.x** cryptographic harness. It uses
SHA-256 chunk digests and a `<sha256>.chunk` disk layout that do **not** describe
the current Rust `meshfs` v2.5.9 engine.

The canonical v2.5.9 contract is:

- fixed 4 MiB chunks (`4,194,304` bytes);
- BLAKE3 digests stored at `<chunks_dir>/<2-char-prefix>/<hash>` (no `.chunk` suffix);
- `blake3:<hex>` Merkle roots;
- HTTP CAS route `GET|POST /api/v1/meshfs/cas/chunk/:hash`.

See `../LAW.md` and `../src/chunk.rs` for the source of truth.
