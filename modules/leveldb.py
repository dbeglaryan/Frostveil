"""
A small, read-only LevelDB reader in pure Python.

Chromium stores LocalStorage, IndexedDB and extension state in LevelDB. This
module reads the write-ahead log (.log) and the sorted table files (.ldb / .sst),
including Snappy-compressed blocks, so those stores can be parsed without the
LevelDB C library. It only reads; it never writes.

The public entry point is read_store(folder): it merges the .log and every .ldb
by sequence number and returns the current value of each key, newest wins, with
deletions removed.
"""
import struct
from pathlib import Path

# LevelDB log record types
_FULL, _FIRST, _MIDDLE, _LAST = 1, 2, 3, 4
_BLOCK_SIZE = 32768
_HEADER = 7  # crc(4) + length(2) + type(1)
_SST_MAGIC = 0xdb4775248b80fb57


# ---------------------------------------------------------------------------
# Snappy block decompression (no third-party library)
# ---------------------------------------------------------------------------
def snappy_decompress(data: bytes) -> bytes:
    """Decompress one Snappy block. Raises ValueError on malformed input."""
    # Preamble: the uncompressed length as a varint
    length, pos = _read_varint(data, 0)
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind = tag & 0x03
        if kind == 0:  # literal
            n = tag >> 2
            if n >= 60:
                extra = n - 59
                n = int.from_bytes(data[pos:pos + extra], "little")
                pos += extra
            n += 1
            out += data[pos:pos + n]
            pos += n
        else:
            if kind == 1:  # copy with 1-byte offset
                run = ((tag >> 2) & 0x07) + 4
                offset = ((tag >> 5) << 8) | data[pos]
                pos += 1
            elif kind == 2:  # copy with 2-byte offset
                run = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 2], "little")
                pos += 2
            else:  # copy with 4-byte offset
                run = (tag >> 2) + 1
                offset = int.from_bytes(data[pos:pos + 4], "little")
                pos += 4
            if offset == 0 or offset > len(out):
                raise ValueError("bad snappy copy offset")
            start = len(out) - offset
            for i in range(run):  # may overlap, so copy one byte at a time
                out.append(out[start + i])
    if len(out) != length:
        raise ValueError("snappy length mismatch")
    return bytes(out)


def _read_varint(data: bytes, pos: int):
    result = shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            break
    raise ValueError("bad varint")


# ---------------------------------------------------------------------------
# .log (write-ahead log) reader
# ---------------------------------------------------------------------------
def read_log(path: Path):
    """Yield (key, value, deleted, seq) from a LevelDB .log file."""
    data = Path(path).read_bytes()
    pos = 0
    record = bytearray()
    while pos + _HEADER <= len(data):
        # If fewer than 7 bytes remain in the 32 KiB block, it is zero padding
        in_block = _BLOCK_SIZE - (pos % _BLOCK_SIZE)
        if in_block < _HEADER:
            pos += in_block
            continue
        length = struct.unpack_from("<H", data, pos + 4)[0]
        rtype = data[pos + 6]
        pos += _HEADER
        chunk = data[pos:pos + length]
        pos += length
        if rtype == _FULL:
            yield from _parse_batch(chunk)
        elif rtype == _FIRST:
            record = bytearray(chunk)
        elif rtype in (_MIDDLE, _LAST):
            record += chunk
            if rtype == _LAST:
                yield from _parse_batch(bytes(record))
                record = bytearray()


def _parse_batch(batch: bytes):
    """A LevelDB WriteBatch: seq(8) + count(4) + records."""
    if len(batch) < 12:
        return
    seq = struct.unpack_from("<Q", batch, 0)[0]
    count = struct.unpack_from("<I", batch, 8)[0]
    pos = 12
    for _ in range(count):
        if pos >= len(batch):
            break
        op = batch[pos]
        pos += 1
        try:
            klen, pos = _read_varint(batch, pos)
            key = batch[pos:pos + klen]
            pos += klen
            if op == 1:  # put
                vlen, pos = _read_varint(batch, pos)
                value = batch[pos:pos + vlen]
                pos += vlen
                yield key, value, False, seq
            else:  # delete
                yield key, b"", True, seq
        except ValueError:
            break
        seq += 1


# ---------------------------------------------------------------------------
# .ldb / .sst sorted table reader
# ---------------------------------------------------------------------------
def read_table(path: Path):
    """Yield (key, value, deleted, seq) from a LevelDB .ldb/.sst table."""
    data = Path(path).read_bytes()
    if len(data) < 48:
        return
    footer = data[-48:]
    if struct.unpack_from("<Q", footer, 40)[0] != _SST_MAGIC:
        raise ValueError("not a LevelDB table")
    pos = 0
    _meta_off, _meta_size, pos = _read_handle(footer, pos)   # metaindex (filters) - skipped
    index_off, index_size, pos = _read_handle(footer, pos)

    for _ikey, handle in _block_entries(data, index_off, index_size):
        off, size, _ = _read_handle(handle, 0)
        for ikey, value in _block_entries(data, off, size):
            # The stored key is the user key plus an 8-byte trailer: seq<<8 | type
            if len(ikey) < 8:
                continue
            trailer = struct.unpack_from("<Q", ikey, len(ikey) - 8)[0]
            user_key = ikey[:-8]
            seq = trailer >> 8
            is_value = (trailer & 0xFF) == 1
            yield user_key, value, not is_value, seq


def _read_handle(data: bytes, pos: int):
    offset, pos = _read_varint(data, pos)
    size, pos = _read_varint(data, pos)
    return offset, size, pos


def _block_entries(data: bytes, offset: int, size: int):
    """Decode one LevelDB block (handles Snappy) into (key, value) pairs."""
    raw = data[offset:offset + size]
    comp = data[offset + size]  # 1-byte compression type after the block contents
    if comp == 1:
        raw = snappy_decompress(raw)
    # The last 4 bytes are the restart count; restarts bound the entries
    if len(raw) < 4:
        return
    num_restarts = struct.unpack_from("<I", raw, len(raw) - 4)[0]
    entries_end = len(raw) - 4 - num_restarts * 4
    pos = 0
    key = b""
    while pos < entries_end:
        shared, pos = _read_varint(raw, pos)
        non_shared, pos = _read_varint(raw, pos)
        value_len, pos = _read_varint(raw, pos)
        key = key[:shared] + raw[pos:pos + non_shared]
        pos += non_shared
        value = raw[pos:pos + value_len]
        pos += value_len
        yield key, value


# ---------------------------------------------------------------------------
# Merge a whole store: .log over .ldb, newest sequence wins
# ---------------------------------------------------------------------------
def read_store(folder: Path):
    """Return {key: value} for the current state of a LevelDB folder.

    Later writes and deletions win. Keys and values are bytes. A caller that
    only has a safe copy of individual files can call read_log / read_table.
    """
    folder = Path(folder)
    newest = {}   # key -> (seq, value, deleted)
    sources = sorted(folder.glob("*.ldb")) + sorted(folder.glob("*.sst")) + sorted(folder.glob("*.log"))
    for source in sources:
        reader = read_log if source.suffix == ".log" else read_table
        try:
            for key, value, deleted, seq in reader(source):
                have = newest.get(key)
                if have is None or seq >= have[0]:
                    newest[key] = (seq, value, deleted)
        except (ValueError, OSError, struct.error):
            continue
    return {k: v for k, (s, v, deleted) in newest.items() if not deleted}
