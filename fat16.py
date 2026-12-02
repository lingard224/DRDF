"""Read root-directory entries and locate unallocated runs in flat FAT16 images."""
import struct
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class DirectoryEntry:
    slot: int
    offset: int
    name: str
    deleted: bool
    start_cluster: int
    size: int


class FAT16:
    def __init__(self, image):
        self.image = image
        if len(image) < 512 or image[510:512] != b"\x55\xaa":
            raise ValueError("Missing FAT boot-sector signature")
        (self.sector_bytes, self.sectors_per_cluster, reserved, self.fat_copies,
         self.root_entries, short_total, _, self.fat_sectors, _, _, _, long_total) = (
            struct.unpack_from("<HBHBHHBHHHII", image, 11)
        )
        if (self.sector_bytes not in (512, 1024, 2048, 4096)
                or self.sectors_per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128)
                or not reserved or self.fat_copies not in (1, 2)
                or not self.root_entries or not self.fat_sectors):
            raise ValueError("Invalid or unsupported FAT16 BPB")
        self.cluster_bytes = self.sector_bytes * self.sectors_per_cluster
        self.total_sectors = short_total or long_total
        self.fat_start = reserved * self.sector_bytes
        self.fat_bytes = self.fat_sectors * self.sector_bytes
        self.root_lba = reserved + self.fat_copies * self.fat_sectors
        self.root_start = self.root_lba * self.sector_bytes
        root_bytes = self.root_entries * 32
        root_sectors = (root_bytes + self.sector_bytes - 1) // self.sector_bytes
        self.data_lba = self.root_lba + root_sectors
        self.data_start = self.data_lba * self.sector_bytes
        self.cluster_count = (self.total_sectors - self.data_lba) // self.sectors_per_cluster
        if (self.total_sectors * self.sector_bytes != len(image)
                or not 4085 <= self.cluster_count < 65525
                or (self.cluster_count + 2) * 2 > self.fat_bytes):
            raise ValueError("Image is not a complete flat FAT16 volume")

    def entry(self, slot):
        if not 0 <= slot < self.root_entries:
            raise ValueError(f"Directory slot {slot} is out of range")
        offset = self.root_start + 32 * slot
        raw = self.image[offset:offset + 32]
        marker, attributes = raw[0], raw[11]
        if not marker or attributes & 0x18:
            return None
        name_bytes = b"\xe5" + raw[1:8] if marker == 0x05 else raw[:8]
        name = name_bytes.decode("cp437").rstrip()
        deleted = marker == 0xe5
        if deleted:
            name = "?" + name[1:]
        extension = raw[8:11].decode("cp437").rstrip()
        if extension:
            name += "." + extension
        start, size = struct.unpack_from("<HI", raw, 26)
        return DirectoryEntry(slot, offset, name, deleted, start, size)

    def entries(self):
        for slot in range(self.root_entries):
            if self.image[self.root_start + 32 * slot] == 0:
                break
            record = self.entry(slot)
            if record is not None:
                yield record

    def summary(self):
        return {
            "format": "FAT16",
            "sector_bytes": self.sector_bytes,
            "cluster_bytes": self.cluster_bytes,
            "fat_copies": self.fat_copies,
            "total_sectors": self.total_sectors,
            "root_lba": self.root_lba,
            "data_lba": self.data_lba,
            "cluster_count": self.cluster_count,
            "entries": [asdict(record) for record in self.entries()],
        }

    def recover(self, slot):
        record = next((item for item in self.entries() if item.slot == slot), None)
        if record is None or not record.deleted:
            raise ValueError(f"Slot {slot} is not a deleted root-directory short entry")
        if not record.size:
            if record.start_cluster:
                raise ValueError("Empty directory entry has a nonzero start cluster")
            return record, None, b""

        start = record.start_cluster
        count = (record.size + self.cluster_bytes - 1) // self.cluster_bytes
        stop = start + count
        if start < 2 or stop > min(self.cluster_count + 2, 0xfff0):
            raise ValueError("Contiguous range inferred from the directory is outside valid data clusters")
        for cluster in range(start, stop):
            for copy in range(self.fat_copies):
                position = self.fat_start + copy * self.fat_bytes + cluster * 2
                value = struct.unpack_from("<H", self.image, position)[0]
                if value:
                    raise ValueError(
                        f"Cluster {cluster} is not free in FAT copy {copy + 1} (0x{value:04x})"
                    )
        offset = self.data_start + (start - 2) * self.cluster_bytes
        return record, offset, self.image[offset:offset + record.size]
