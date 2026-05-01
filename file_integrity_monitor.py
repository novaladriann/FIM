import os
import sys
import json
import hmac
import hashlib
import argparse
from pathlib import Path
from datetime import datetime


#Konfigurasi
BASELINE_FILE   = "baseline.json"
HASH_ALGO       = "sha256"          # SHA-256 untuk hash tiap file
HMAC_ALGO       = hashlib.sha256    # HMAC-SHA256 untuk proteksi baseline
PBKDF2_ITERS    = 200_000           # iterasi PBKDF2 (NIST SP 800-132)
PBKDF2_SALT     = b"fim_baseline_v1_salt_kriptografi"
CHUNK_SIZE      = 65_536            # 64 KB per chunk (efisien untuk file besar)


#Utilitas Hash
def compute_file_hash(filepath: str) -> str:
    h = hashlib.new(HASH_ALGO)
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_folder(folder: str, baseline_filename: str) -> dict:
    result = {}
    root_path = Path(folder).resolve()

    for dirpath, _, filenames in os.walk(root_path):
        for name in sorted(filenames):
            if name == baseline_filename:
                continue                         # lewati file baseline
            full = Path(dirpath) / name
            rel  = str(full.relative_to(root_path))
            try:
                result[rel] = compute_file_hash(str(full))
            except (PermissionError, OSError) as exc:
                _warn(f"Tidak bisa membaca '{rel}': {exc}")
    return result


#Utilitas HMAC & Key Derivation 

def derive_key(password: str) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        PBKDF2_SALT,
        PBKDF2_ITERS,
        dklen=32
    )


def make_hmac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, HMAC_ALGO).hexdigest()


def check_hmac(key: bytes, data: bytes, mac_hex: str) -> bool:
    expected = make_hmac(key, data)
    return hmac.compare_digest(expected, mac_hex)


#Operasi Baseline 

def cmd_init(folder: str, password: str) -> None:
    folder_path    = Path(folder).resolve()
    baseline_path  = folder_path / BASELINE_FILE

    _info(f"Memindai folder: {folder_path}")
    hashes = scan_folder(str(folder_path), BASELINE_FILE)
    count  = len(hashes)
    _info(f"Memindai {count} file...")

    # Struktur data baseline
    baseline_data = {
        "metadata": {
            "created_at"  : datetime.now().isoformat(),
            "folder"      : str(folder_path),
            "algorithm"   : HASH_ALGO,
            "file_count"  : count,
            "fim_version" : "1.0"
        },
        "files": hashes
    }

    # Serialisasi deterministik (sort_keys) → bytes untuk HMAC
    payload_bytes = json.dumps(
        baseline_data, indent=2, sort_keys=True, ensure_ascii=False
    ).encode("utf-8")

    # Hitung HMAC dari payload
    key = derive_key(password)
    mac = make_hmac(key, payload_bytes)

    # Simpan: payload + HMAC dalam satu file JSON
    output = {
        "baseline" : baseline_data,
        "hmac"     : mac
    }
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, sort_keys=True, ensure_ascii=False)

    _info(f"Baseline disimpan: {baseline_path} (HMAC dilindungi)")
    print()
    _ok(f"{count} file tercatat dalam baseline.")


def cmd_check(folder: str, password: str) -> None:
    folder_path   = Path(folder).resolve()
    baseline_path = folder_path / BASELINE_FILE

    #1. Pastikan baseline ada 
    if not baseline_path.exists():
        _error("Baseline tidak ditemukan. Jalankan 'init' terlebih dahulu.")
        sys.exit(1)

    #2. Baca dan parse baseline
    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            stored = json.load(f)
    except (json.JSONDecodeError, OSError) as exc:
        _error(f"Gagal membaca baseline: {exc}")
        sys.exit(1)

    baseline_data = stored.get("baseline")
    stored_mac    = stored.get("hmac")

    if not baseline_data or not stored_mac:
        _error("Format baseline tidak valid!")
        sys.exit(1)

    #3. Verifikasi HMAC baseline 
    key           = derive_key(password)
    payload_bytes = json.dumps(
        baseline_data, indent=2, sort_keys=True, ensure_ascii=False
    ).encode("utf-8")

    if not check_hmac(key, payload_bytes, stored_mac):
        _error("Baseline dimodifikasi! HMAC tidak valid — baseline tidak dipercaya.")
        print()
        print("  Kemungkinan penyebab:")
        print("    1. Baseline telah dimanipulasi oleh pihak tidak sah")
        print("    2. Password yang dimasukkan salah")
        sys.exit(1)

    #4. Pindai kondisi folder saat ini
    _info(f"Memindai folder: {folder_path}")
    current = scan_folder(str(folder_path), BASELINE_FILE)
    _info(f"Memindai {len(current)} file...")

    baseline_files = baseline_data.get("files", {})

    #5. Hitung perbedaan
    b_set    = set(baseline_files.keys())
    c_set    = set(current.keys())
    new_     = sorted(c_set - b_set)
    deleted_ = sorted(b_set - c_set)
    common   = b_set & c_set

    modified_ = sorted(p for p in common if current[p] != baseline_files[p])
    ok_       = [p for p in common if current[p] == baseline_files[p]]

    #6. Tampilkan laporan
    print()
    print("=" * 64)
    print("  LAPORAN INTEGRITAS FILE")
    meta = baseline_data.get("metadata", {})
    print(f"  Baseline dibuat : {meta.get('created_at', '-')}")
    print(f"  Folder          : {folder_path}")
    print("=" * 64)

    _ok(f"{len(ok_)} file tidak berubah")

    for path in new_:
        print(f"[BARU]   {path} (tidak ada di baseline)")

    for path in deleted_:
        print(f"[HAPUS]  {path} (ada di baseline, sekarang hilang)")

    for path in modified_:
        print(f"[UBAH]   {path} (hash berubah — isi dimodifikasi!)")
        print(f"           Baseline : {baseline_files[path][:16]}...")
        print(f"           Sekarang : {current[path][:16]}...")

    #7. Ringkasan 
    anomali = len(new_) + len(deleted_) + len(modified_)
    print()
    print("=" * 64)
    print("  RINGKASAN")
    print(f"  File tidak berubah  : {len(ok_)}")
    print(f"  File baru           : {len(new_)}")
    print(f"  File dihapus        : {len(deleted_)}")
    print(f"  File dimodifikasi   : {len(modified_)}")
    if anomali == 0:
        print()
        _ok("Semua file AMAN — tidak ada perubahan terdeteksi.")
    else:
        print()
        print(f"  ⚠  {anomali} ANOMALI TERDETEKSI!")
    print("=" * 64)


#Helper Output 
def _info(msg: str) -> None:
    print(f"[INIT]   {msg}" if "Memindai" in msg or "Baseline" in msg else f"[INFO]   {msg}")


def _ok(msg: str) -> None:
    print(f"[OK]     {msg}")


def _warn(msg: str) -> None:
    print(f"[WARN]   {msg}", file=sys.stderr)


def _error(msg: str) -> None:
    print(f"[ERROR]  {msg}", file=sys.stderr)


#Antarmuka CLI 
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fim.py",
        description="File Integrity Monitor — SHA-256 + HMAC-SHA256",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Contoh:
  python fim.py init  ./dokumen --password P@ssw0rd_rahasia
  python fim.py check ./dokumen --password P@ssw0rd_rahasia
        """
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # sub-command: init
    p_init = sub.add_parser("init",  help="Buat baseline integritas file")
    p_init.add_argument("folder",     help="Folder yang akan dipantau")
    p_init.add_argument("--password", required=True,
                        help="Password untuk proteksi HMAC baseline")

    # sub-command: check
    p_chk  = sub.add_parser("check", help="Verifikasi integritas terhadap baseline")
    p_chk.add_argument("folder",      help="Folder yang akan diverifikasi")
    p_chk.add_argument("--password",  required=True,
                       help="Password yang sama dengan saat 'init'")

    return parser

def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    if not Path(args.folder).is_dir():
        _error(f"Folder tidak ditemukan: '{args.folder}'")
        sys.exit(1)

    if args.command == "init":
        cmd_init(args.folder, args.password)
    elif args.command == "check":
        cmd_check(args.folder, args.password)


if __name__ == "__main__":
    main()