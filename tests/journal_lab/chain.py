#!/usr/bin/env python3
"""Make generated journal files look like one journald file chain.

    chain.py FILE SEQNUM_ID [SEQNUM_SHIFT]

journald keeps one sequence number ID, and keeps counting, across rotations
and clean restarts. systemd-journal-remote gives every output file a new ID
and numbers its entries from 1. This rewrites the ID in the file header and,
optionally, adds SEQNUM_SHIFT to every entry's sequence number, so several
generated files can be chained like the files of a real host.

Only for files produced by systemd-journal-remote from gen_entries.py:
uncompressed, unsealed, never a file journald is writing.
"""
import struct
import sys

HEADER_SEQNUM_ID = 72
HEADER_SIZE = 88
HEADER_TAIL_SEQNUM = 160
HEADER_HEAD_SEQNUM = 168
OBJECT_ENTRY = 3


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    path, seqnum_id = sys.argv[1], bytes.fromhex(sys.argv[2])
    shift = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    if len(seqnum_id) != 16:
        sys.exit("SEQNUM_ID must be 32 hex digits")

    with open(path, "rb") as f:
        data = bytearray(f.read())
    if data[:8] != b"LPKSHHRH":
        sys.exit(f"{path}: not a journal file")

    data[HEADER_SEQNUM_ID:HEADER_SEQNUM_ID + 16] = seqnum_id
    if shift:
        for offset in (HEADER_TAIL_SEQNUM, HEADER_HEAD_SEQNUM):
            value = struct.unpack_from("<Q", data, offset)[0]
            struct.pack_into("<Q", data, offset, value + shift)

        # Objects follow the header, each 8-byte aligned with a 16-byte
        # object header (type, flags, 6 reserved bytes, 64-bit size). An
        # entry object stores its sequence number right after it.
        pos = struct.unpack_from("<Q", data, HEADER_SIZE)[0]
        while pos + 16 <= len(data):
            size = struct.unpack_from("<Q", data, pos + 8)[0]
            if size < 16:
                break
            if data[pos] == OBJECT_ENTRY:
                value = struct.unpack_from("<Q", data, pos + 16)[0]
                struct.pack_into("<Q", data, pos + 16, value + shift)
            pos += (size + 7) & ~7

    with open(path, "wb") as f:
        f.write(data)


if __name__ == "__main__":
    main()
