"""Extract regular files to a fresh, flat directory."""

import bz2
import gzip
import lzma
import stat
import tarfile
import tempfile
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path, PureWindowsPath

from rozetta.utils.files import LIMIT, safe_name

COUNT = 256
RATIO = 100


class BoundedReader:
    """Count headers and skipped payloads as well as extracted bytes."""

    def __init__(self, stream):
        self.stream = stream
        self.left = LIMIT + 2 * 1024 * 1024

    def read(self, size):
        if size < 0 or size > self.left:
            raise ValueError("Tar stream limit reached")
        data = self.stream.read(size)
        self.left -= len(data)
        return data


@contextmanager
def open_archive(path, zipped):
    with path.open("rb") as raw:
        if zipped:
            # Reject large central directories before ZipFile builds its index.
            raw.seek(max(0, path.stat().st_size - 65557))
            end = raw.read().rsplit(b"PK\x05\x06", 1)[-1]
            if len(end) < 18 or int.from_bytes(end[8:12], "little") > 1024 * 1024:
                raise ValueError("Zip directory limit reached")
            with zipfile.ZipFile(raw) as archive:
                yield archive
            return
        magic = raw.read(6)
        raw.seek(0)
        stream = raw
        for signature, reader in (
            (b"\x1f\x8b", gzip.GzipFile),
            (b"BZh", bz2.BZ2File),
            (b"\xfd7zXZ", lzma.LZMAFile),
        ):
            if magic.startswith(signature):
                stream = reader(fileobj=raw) if reader is gzip.GzipFile else reader(raw)
                break
        with stream, tarfile.open(fileobj=BoundedReader(stream), mode="r|") as archive:
            yield archive


def extract(path, note, budget=None):
    if budget is None:
        budget = {"files": COUNT, "bytes": LIMIT}
    if not budget["files"] or not budget["bytes"]:
        note("Archive limit reached.")
        return
    folder = Path(tempfile.mkdtemp(dir=path.parent))
    remaining = min(budget["bytes"], path.stat().st_size * RATIO)
    zipped = zipfile.is_zipfile(path)
    try:
        with open_archive(path, zipped) as archive:
            members = archive.infolist() if zipped else archive
            for index, item in enumerate(members):
                if budget["files"] <= 0:
                    note("Skipped remaining archive entries (file limit).")
                    break
                budget["files"] -= 1
                name = item.filename if zipped else item.name
                parts = PureWindowsPath(name)
                if zipped:
                    size = item.file_size
                    valid = stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                    valid &= size <= RATIO * item.compress_size
                    valid &= item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    directory = item.is_dir()
                else:
                    size = item.size
                    valid = item.isreg() and not item.sparse
                    directory = item.isdir()
                if directory:
                    continue
                if parts.anchor or ".." in parts.parts or not valid or not 0 <= size <= remaining:
                    note(f"Skipped unsafe or oversized entry {safe_name(name)}")
                    continue
                budget["bytes"] -= size
                remaining -= size
                dest = folder / f"{index}_{safe_name(name)}"
                try:
                    with archive.open(item) if zipped else archive.extractfile(item) as src:
                        data = src.read(size + 1)
                    if len(data) != size:
                        raise ValueError("Incorrect member size")
                    with dest.open("xb") as out:
                        out.write(data)
                    yield dest
                except (
                    OSError,
                    ValueError,
                    RuntimeError,
                    EOFError,
                    tarfile.TarError,
                    zipfile.BadZipFile,
                    zlib.error,
                    lzma.LZMAError,
                ):
                    note(f"Skipped damaged entry {safe_name(name)}")
    except (
        OSError,
        EOFError,
        ValueError,
        tarfile.TarError,
        zipfile.BadZipFile,
        zlib.error,
        lzma.LZMAError,
    ):
        note("Skipped unreadable archive.")
