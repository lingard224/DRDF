"""Create synthetic evidence, drive the CLI, and verify the exported artifacts."""
import argparse
import hashlib
import json
import random
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from png_carver import IEND, SIGNATURE

BLOCK = 512
APP = Path(__file__).with_name("triage.py")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def png_chunk(kind, data):
    payload = kind + data
    return struct.pack(">I", len(data)) + payload + struct.pack(">I", zlib.crc32(payload))


def reference_png():
    width, height = 52, 25
    rng = random.Random(402)
    rows = b"".join(b"\x00" + rng.randbytes(width * 3) for _ in range(height))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return SIGNATURE + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", zlib.compress(rows)) + IEND


def fat16_fixture(text):
    image = bytearray(8192 * BLOCK)
    image[:11] = b"\xeb\x3c\x90TRIAGELB"
    struct.pack_into("<HBHBHHBHHHII", image, 11, BLOCK, 1, 1, 2, 64, 8192,
                     0xf8, 32, 32, 64, 0, 0)
    image[36:62] = b"\x80\x00\x29\x04\x00\x4c\xabTRIAGE04   FAT16   "
    image[510:512] = b"\x55\xaa"
    for fat_begin in (BLOCK, 33 * BLOCK):
        struct.pack_into("<HHH", image, fat_begin, 0xfff8, 0xffff, 0xffff)

    def place(slot, short_name, cluster, data):
        entry = 65 * BLOCK + slot * 32
        image[entry:entry + 11] = short_name
        image[entry + 11] = 0x20
        struct.pack_into("<HI", image, entry + 26, cluster, len(data))
        offset = (69 + cluster - 2) * BLOCK
        image[offset:offset + len(data)] = data

    place(0, b"ACTIVE  TXT", 2, b"Allocated reference entry.\r\n")
    place(1, b"\xe5OTES   TXT", 7, text)
    return image


def png_fixture(photo, duplicate=False):
    prefix = photo[:3 * BLOCK]
    suffix = photo[3 * BLOCK:]
    positions = [(22, prefix), (10, suffix)]
    if duplicate:
        positions.append((35, suffix))
    image = bytearray(random.Random(404).randbytes(64 * BLOCK))
    for index, piece in positions:
        start = index * BLOCK
        image[start:start + len(piece)] = piece
    return image


def fixtures(folder):
    folder.mkdir()
    text = b"Controlled data for the digital forensics classroom. Evidence ID: DEMO-04.\r\n" * 20
    photo = reference_png()
    fat = fat16_fixture(text)
    (folder / "reference.txt").write_bytes(text)
    (folder / "reference.png").write_bytes(photo)
    (folder / "fat16_deleted.img").write_bytes(fat)
    occupied = bytearray(fat)
    struct.pack_into("<H", occupied, 33 * BLOCK + 7 * 2, 0xffff)
    (folder / "fat16_reused.img").write_bytes(occupied)
    overwritten = bytearray(fat)
    start = (69 + 7 - 2) * BLOCK
    overwritten[start] ^= 1
    (folder / "fat16_overwritten.img").write_bytes(overwritten)
    (folder / "png_reverse.img").write_bytes(png_fixture(photo))
    (folder / "png_ambiguous.img").write_bytes(png_fixture(photo, duplicate=True))
    return text, photo


def exercise(folder):
    folder = folder.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    inputs = folder / "inputs"
    text, photo = fixtures(inputs)
    fat = inputs / "fat16_deleted.img"
    reverse = inputs / "png_reverse.img"
    ambiguous = inputs / "png_ambiguous.img"
    image_hashes = {p.name: digest(p.read_bytes()) for p in sorted(inputs.glob("*.img"))}
    stages = []

    def call(name, *args, error=None):
        command = [sys.executable, "-X", "utf8", "-B", str(APP), *map(str, args)]
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
        stages.append({"id": name, "command": [str(a).replace(str(folder), "<run>") for a in args],
                       "exit_code": result.returncode, "error": result.stderr.strip() or None})
        if error is not None:
            assert result.returncode == 2 and error in result.stderr, (name, result)
            return None
        assert result.returncode == 0, (name, result)
        return json.loads(result.stdout)

    input_sha = image_hashes[fat.name]
    checked = call("E01_hash", "verify", fat, "--expect", input_sha)
    assert checked["sha256"] == input_sha and checked["matched_expected"]
    call("E02_hash_mismatch", "verify", fat, "--expect", "0" * 64, error="SHA-256 mismatch")
    copy = folder / "01_acquisition"
    acquired = call("E03_acquire", "acquire", fat, copy, "--expect", input_sha)
    working = copy / "evidence.img"
    original_copy = working.read_bytes()
    assert original_copy == fat.read_bytes()
    assert acquired["input"]["sha256_after"] == acquired["copy"]["sha256"] == input_sha
    call("E04_no_overwrite", "acquire", fat, copy, error="01_acquisition")
    assert working.read_bytes() == original_copy

    listed = call("E05_fat_list", "fat-list", working, "--output", folder / "02_directory")
    volume = listed["volume"]
    active, deleted = volume["entries"]
    assert volume["cluster_count"] == 8123 and volume["data_lba"] == 69
    assert active["name"] == "ACTIVE.TXT" and not active["deleted"]
    assert deleted["name"] == "?OTES.TXT" and deleted["deleted"] and deleted["start_cluster"] == 7

    recovered = folder / "03_fat_recovered"
    exact = call("E06_fat_recover", "fat-recover", working, 1, recovered,
                 "--expect-file", digest(text))["recovery"]
    assert exact["assessment"] == "reference_match" and exact["offset"] == 37888
    assert (recovered / exact["name"]).read_bytes() == text
    bad_run = folder / "bad_fat"
    call("E07_reused_cluster", "fat-recover", inputs / "fat16_reused.img", 1, bad_run,
         error="Cluster 7 is not free in FAT copy 2")
    call("E08_overwrite_mismatch", "fat-recover", inputs / "fat16_overwritten.img", 1, bad_run,
         "--expect-file", digest(text), error="recovered bytes differ from the reference")
    assert not bad_run.exists()

    uncertain = folder / "04_fat_unverified"
    estimated = call("E09_unverified_candidate", "fat-recover", inputs / "fat16_overwritten.img",
                     1, uncertain)["recovery"]
    assert estimated["assessment"] == "unverified_candidate" and estimated["sha256"] != digest(text)
    call("E10_invalid_fat", "fat-list", reverse, error="Missing FAT boot-sector signature")

    forward_dir = folder / "05_png_forward"
    forward = call("E11_forward_png", "png-carve", reverse, forward_dir, "--mode", "forward")["carving"]
    assert forward["valid_layouts"] == 0 and not list(forward_dir.glob("*.png"))
    reverse_dir = folder / "06_png_reverse"
    carved = call("E12_reverse_png", "png-carve", reverse, reverse_dir)["carving"]
    assert carved["valid_layouts"] == 1 and carved["validated"] == 255
    candidate = carved["results"][0]
    assert candidate["extents"] == [
        {"offset":11264, "end_exclusive":12800},
        {"offset":5120, "end_exclusive":5120 + len(photo) - 1536},
    ]
    assert (reverse_dir / candidate["name"]).read_bytes() == photo

    repeated_dir = folder / "07_png_ambiguous"
    repeated = call("E13_png_ambiguity", "png-carve", ambiguous, repeated_dir)["carving"]
    assert repeated["valid_layouts"] == 2 and repeated["distinct_contents"] == 1
    assert all((repeated_dir / hit["name"]).read_bytes() == photo for hit in repeated["results"])
    assert all(digest((inputs / name).read_bytes()) == expected for name, expected in image_hashes.items())
    assert digest(working.read_bytes()) == input_sha
    report = {
        "python": sys.version.split()[0], "zlib": zlib.ZLIB_RUNTIME_VERSION,
        "checks_passed": len(stages), "stages": stages, "input_sha256": image_hashes,
        "working_copy_sha256": input_sha, "fat_listing": volume,
        "fat_recovered": exact, "fat_overwritten_unverified": estimated,
        "png_forward": forward, "png_reverse": carved, "png_ambiguous": repeated,
        "reference_text_sha256": digest(text), "reference_png_sha256": digest(photo),
        "report_note": "Synthetic cases only. Input and working-image bytes checked after all runs.",
    }
    dump(folder / "experiment_results.json", report)
    print(f"{len(stages)} CLI checks passed. Outputs saved to {folder.name}.")
    print(f"FAT16: {exact['size']} bytes at {exact['offset']}; reference SHA-256 {exact['sha256']}")
    print(f"PNG: {carved['valid_layouts']} reverse layout, {carved['validated']} tested; "
          f"repeated-tail layouts={repeated['valid_layouts']}, contents={repeated['distinct_contents']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for inputs, outputs and audit logs")
    exercise(parser.parse_args().directory)
