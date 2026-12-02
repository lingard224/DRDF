"""Evidence Triage: read-only analysis of flat disk images."""
import argparse
import hashlib
import json
import mmap
import re
import shutil
import sys
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from fat16 import FAT16
from png_carver import MODES, carve, describe

VERSION = "1.0.0"
BUFFER = 1024 * 1024


def hash_stream(stream):
    stream.seek(0)
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(BUFFER), b""):
        digest.update(block)
    return digest.hexdigest()


def sha256_arg(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("use 64 hexadecimal characters for SHA-256")
    return value.lower()


def audit_record(command, path, size, before, after, started, fields):
    return {
        "tool": "Evidence Triage",
        "version": VERSION,
        "command": command,
        "started_utc": started,
        "completed_utc": now_utc(),
        "input": {"name": path.name, "size": size,
                  "sha256_before": before, "sha256_after": after},
        **fields,
    }


def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def confirm_same(before, after, label):
    if before != after:
        raise ValueError(f"SHA-256 mismatch: {label}")


@contextmanager
def output_directory(path):
    """Use a new directory and remove partial files created by a failed run."""
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as error:
        raise ValueError(f"Output path already exists: {path.name}") from error
    created = []
    try:
        yield created
    except (OSError, ValueError, KeyboardInterrupt):
        for file in reversed(created):
            file.unlink(missing_ok=True)
        path.rmdir()
        raise


def create_file(path, created):
    stream = path.open("xb")
    created.append(path)
    return stream


def write_audit(folder, created, data):
    with create_file(folder / "audit.json", created) as stream:
        stream.write((json.dumps(data, ensure_ascii=True, indent=2) + "\n").encode("utf-8"))


def acquire(path, folder, expected=None):
    started = now_utc()
    with path.open("rb") as source:
        before = hash_stream(source)
        if expected is not None:
            confirm_same(expected, before, "input differs from the supplied SHA-256")
        source.seek(0)
        with output_directory(folder) as created:
            copy = folder / "evidence.img"
            with create_file(copy, created) as destination:
                shutil.copyfileobj(source, destination, length=BUFFER)
            after = hash_stream(source)
            with copy.open("rb") as destination:
                copy_hash = hash_stream(destination)
                size = destination.tell()
            confirm_same(before, after, "input changed during copying")
            confirm_same(before, copy_hash, "copy differs from input")
            report = audit_record("acquire", path, size, before, after, started,
                                  {"copy": {"name": copy.name, "sha256": copy_hash}})
            write_audit(folder, created, report)
            return report


def verify(path, expected=None):
    with path.open("rb") as source:
        computed = hash_stream(source)
        size = source.tell()
    if expected is not None:
        confirm_same(expected, computed, "input differs from the supplied SHA-256")
    return {"command": "verify", "name": path.name, "size": size,
            "sha256": computed, "matched_expected": True if expected is not None else None}


def analyze(args):
    path = args.image
    started = now_utc()
    exports = []
    with path.open("rb") as source:
        before = hash_stream(source)
        size = source.tell()
        if not size:
            raise ValueError("Cannot analyze an empty image")
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as image:
            if args.command == "fat-list":
                fields = {"volume": FAT16(image).summary()}
            elif args.command == "fat-recover":
                entry, offset, content = FAT16(image).recover(args.slot)
                computed = hashlib.sha256(content).hexdigest()
                if args.expect_file is not None:
                    confirm_same(args.expect_file, computed, "recovered bytes differ from the reference")
                name = f"slot_{entry.slot:03d}.bin"
                exports.append((name, content))
                fields = {
                    "recovery": {
                        "entry": asdict(entry), "name": name,
                        "offset": offset, "size": len(content), "sha256": computed,
                        "assessment": "reference_match" if args.expect_file else "unverified_candidate",
                        "method": "contiguous_run_free_in_every_fat",
                    }
                }
            else:
                matches, stats = carve(image, args.block, args.window, args.mode)
                fields = {
                    "parameters": {"mode": args.mode, "block_bytes": args.block,
                                   "window_blocks": args.window},
                    "carving": describe(matches, stats),
                }
                for result, (_, content) in zip(fields["carving"]["results"], matches):
                    name = f"candidate_{result['id']:03d}.png"
                    result["name"] = name
                    exports.append((name, content))
        after = hash_stream(source)
        confirm_same(before, after, "input changed during analysis")

    report = audit_record(args.command, path, size, before, after, started, fields)
    if args.output is not None:
        with output_directory(args.output) as created:
            for filename, content in exports:
                with create_file(args.output / filename, created) as stream:
                    stream.write(content)
            write_audit(args.output, created, report)
    return report


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Evidence Triage {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("verify", help="calculate or check an image's SHA-256")
    check.add_argument("image", type=Path)
    check.add_argument("--expect", type=sha256_arg)

    copy = commands.add_parser("acquire", help="make a checked copy of an existing flat image")
    copy.add_argument("image", type=Path)
    copy.add_argument("output", type=Path, help="new directory")
    copy.add_argument("--expect", type=sha256_arg)

    listing = commands.add_parser("fat-list", help="list active and deleted FAT16 root entries")
    listing.add_argument("image", type=Path)
    listing.add_argument("--output", type=Path, help="optional new directory for the audit record")

    recovery = commands.add_parser("fat-recover", help="extract a deleted FAT16 short entry by slot")
    recovery.add_argument("image", type=Path)
    recovery.add_argument("slot", type=int)
    recovery.add_argument("output", type=Path, help="new directory")
    recovery.add_argument("--expect-file", type=sha256_arg, help="trusted reference SHA-256")

    png = commands.add_parser("png-carve", help="scan and reassemble PNG candidates")
    png.add_argument("image", type=Path)
    png.add_argument("output", type=Path, help="new directory")
    png.add_argument("--block", type=int, default=512)
    png.add_argument("--window", type=int, default=32)
    png.add_argument("--mode", choices=MODES, default="bidirectional")
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "verify":
            result = verify(args.image, args.expect)
        elif args.command == "acquire":
            result = acquire(args.image, args.output, args.expect)
        else:
            result = analyze(args)
    except (ValueError, OSError) as error:
        print(f"Evidence Triage: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
