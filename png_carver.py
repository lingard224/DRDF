"""Carve contiguous or two-fragment PNGs from a read-only block image."""
import hashlib
import struct
import zlib
from bisect import bisect_left

SIGNATURE = b"\x89PNG\r\n\x1a\n"
IEND = b"\x00\x00\x00\x00IEND\xaeB\x60\x82"
MAX_INFLATED = 16 * 1024 * 1024
MODES = ("contiguous", "forward", "bidirectional")


def valid_png(data: bytes) -> bool:
    """Validate the supported PNG subset: noninterlaced RGB8, IHDR/IDAT/IEND."""
    if not data.startswith(SIGNATURE) or len(data) < 45:
        return False
    offset = len(SIGNATURE)
    width = height = 0
    compressed = bytearray()
    while offset + 12 <= len(data):
        length, kind = struct.unpack_from(">I4s", data, offset)
        data_offset = offset + 8
        crc_offset = data_offset + length
        next_offset = crc_offset + 4
        if next_offset > len(data):
            return False
        if zlib.crc32(data[offset + 4:crc_offset]) != struct.unpack_from(">I", data, crc_offset)[0]:
            return False
        if offset == len(SIGNATURE):
            if kind != b"IHDR" or length != 13:
                return False
            width, height, *settings = struct.unpack_from(">IIBBBBB", data, data_offset)
            if not width or not height or settings != [8, 2, 0, 0, 0]:
                return False
            if (3 * width + 1) * height > MAX_INFLATED:
                return False
        elif kind == b"IDAT":
            compressed.extend(data[data_offset:crc_offset])
        elif kind == b"IEND":
            if length or next_offset != len(data) or not compressed:
                return False
            row_bytes = 3 * width + 1
            expected = row_bytes * height
            decoder = zlib.decompressobj()
            try:
                pixels = decoder.decompress(compressed, expected + 1)
            except zlib.error:
                return False
            return (len(pixels) == expected and decoder.eof and not decoder.unused_data
                    and not decoder.unconsumed_tail and max(pixels[::row_bytes]) <= 4)
        else:
            return False
        offset = next_offset
    return False


def find_all(image, marker):
    offset = image.find(marker)
    while offset != -1:
        yield offset
        offset = image.find(marker, offset + 1)


def candidate_layouts(head, footer_byte, block, window, blocks, mode):
    """Yield physical byte extents in logical file order, end offsets exclusive."""
    end_block = footer_byte // block
    start = head * block
    stop = footer_byte + 1
    if end_block >= head:
        yield ((start, stop),)
        if mode != "contiguous":
            for tail in range(head + 2, end_block + 1):
                for split in range(head + 1, tail):
                    yield ((start, split * block), (tail * block, stop))
    elif mode == "bidirectional":
        first_tail = max(0, head - window + 1)
        for tail in range(first_tail, end_block + 1):
            last_split = min(blocks, tail + window)
            for split in range(head + 1, last_split + 1):
                yield ((start, split * block), (tail * block, stop))


def carve(image, block=512, window=32, mode="bidirectional"):
    if not 32 <= block <= 65536 or block & (block - 1):
        raise ValueError("block size must be a power of two from 32 to 65536 bytes")
    if not 1 <= window <= 1024:
        raise ValueError("window must be from 1 to 1024 blocks")
    if not image or len(image) % block:
        raise ValueError("image length must be a positive multiple of the block size")
    if mode not in MODES:
        raise ValueError("unknown carving mode")

    heads = [pos // block for pos in find_all(image, SIGNATURE) if pos % block == 0]
    footers = [pos + len(IEND) - 1 for pos in find_all(image, IEND)]
    candidates = []
    tested = 0
    for head in heads:
        first = bisect_left(footers, max(0, head - window + 1) * block)
        last = bisect_left(footers, (head + window) * block)
        for footer in footers[first:last]:
            for extents in candidate_layouts(head, footer, block, window, len(image) // block, mode):
                tested += 1
                data = b"".join(image[start:stop] for start, stop in extents)
                if valid_png(data):
                    candidates.append((extents, data))
    return candidates, {"headers": len(heads), "footers": len(footers), "validated": tested}


def describe(candidates, stats):
    distinct = {hashlib.sha256(data).hexdigest() for _, data in candidates}
    entries = []
    for index, (extents, data) in enumerate(candidates, 1):
        entries.append({
            "id": index,
            "extents": [{"offset": start, "end_exclusive": stop} for start, stop in extents],
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    return {**stats, "valid_layouts": len(entries), "distinct_contents": len(distinct),
            "results": entries}


