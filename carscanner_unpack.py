#!/usr/bin/env python3
"""
Unpack a Car Scanner ELM OBD2 coding backup (*.bak) into readable text / JSON.

The .bak file is a single BSON document (a BSON array of coding-backup records),
byte-obfuscated with a position-dependent additive keystream:

    key[i] = (88 + i) mod 256        for even i
    key[i] = (187 - i) mod 256       for odd  i
    plain[i] = (cipher[i] - key[i]) mod 256

Decoding is self-validating: the first 4 bytes of the recovered plaintext are the
BSON document length, which must equal the file size, and the whole document must
parse consuming every byte. If the built-in keystream constants do not validate
(e.g. a different app version/seed), the constants are auto-detected by brute force.

Usage:
    python carscanner_unpack.py coding.bak                 # -> coding.txt + coding.json
    python carscanner_unpack.py coding.bak -o out.txt
    python carscanner_unpack.py coding.bak --json out.json
    python carscanner_unpack.py coding.bak --raw           # also dump decoded BSON bytes
"""

import argparse
import datetime
import json
import os
import struct
import sys


# --------------------------------------------------------------------------- #
# De-obfuscation
# --------------------------------------------------------------------------- #
def keystream_byte(i, a_even=88, b_even=1, a_odd=187, b_odd=-1):
    if i & 1:
        return (a_odd + b_odd * i) & 0xFF
    return (a_even + b_even * i) & 0xFF


def deobfuscate(raw, params=(88, 1, 187, -1)):
    a_e, b_e, a_o, b_o = params
    return bytes((raw[i] - keystream_byte(i, a_e, b_e, a_o, b_o)) & 0xFF
                 for i in range(len(raw)))


def _looks_valid(plain, total_len):
    """A correct decode starts with the BSON doc length == file size and ends in 0x00."""
    if len(plain) < 5:
        return False
    declared = struct.unpack_from('<i', plain, 0)[0]
    return declared == total_len and plain[-1] == 0x00


def autodetect_params(raw):
    """Recover the two-parity affine keystream by brute force, validated by a full
    BSON parse. Returns (a_even, b_even, a_odd, b_odd) or None."""
    n = len(raw)
    # The 4-byte little-endian length header equals n, so we know plain[0..3].
    want = struct.pack('<i', n)
    for b_e in (1, 129):            # slopes that keep the observed period-256 structure
        for b_o in (-1, 127, -129, 255):
            # even positions 0/2 pin a_even; odd positions 1/3 pin a_odd
            a_e = (raw[0] - want[0]) & 0xFF
            a_o = (raw[1] - want[1] - b_o * 1) & 0xFF
            p = (a_e, b_e, a_o, b_o)
            plain = deobfuscate(raw, p)
            if not _looks_valid(plain, n):
                continue
            try:                    # accept only if the whole document parses cleanly
                parse_bson_array(plain)
            except (ValueError, IndexError, struct.error, UnicodeDecodeError):
                continue
            return p
    return None


# --------------------------------------------------------------------------- #
# Minimal BSON reader (only the types this format uses)
# --------------------------------------------------------------------------- #
def _read_cstring(buf, o):
    end = buf.index(0, o)
    return buf[o:end].decode('utf-8'), end + 1


def _parse_doc(buf, o):
    doc_len = struct.unpack_from('<i', buf, o)[0]
    end = o + doc_len
    o += 4
    out = {}
    while o < end - 1:
        t = buf[o]; o += 1
        name, o = _read_cstring(buf, o)
        if t == 0x01:                                   # double
            v = struct.unpack_from('<d', buf, o)[0]; o += 8
        elif t == 0x02:                                 # utf-8 string
            slen = struct.unpack_from('<i', buf, o)[0]; o += 4
            v = buf[o:o + slen - 1].decode('utf-8'); o += slen
        elif t in (0x03, 0x04):                         # embedded doc / array
            v, o = _parse_doc(buf, o)
        elif t == 0x05:                                 # binary
            blen = struct.unpack_from('<i', buf, o)[0]; o += 4
            o += 1                                       # subtype
            v = buf[o:o + blen]; o += blen
        elif t == 0x08:                                 # bool
            v = bool(buf[o]); o += 1
        elif t == 0x09:                                 # UTC datetime (ms)
            v = struct.unpack_from('<q', buf, o)[0]; o += 8
        elif t == 0x0A:                                 # null
            v = None
        elif t == 0x10:                                 # int32
            v = struct.unpack_from('<i', buf, o)[0]; o += 4
        elif t == 0x12:                                 # int64
            v = struct.unpack_from('<q', buf, o)[0]; o += 8
        else:
            raise ValueError('unsupported BSON type 0x%02X (name=%r) at offset %d'
                             % (t, name, o - 1))
        out[name] = v
    return out, end


def parse_bson_array(plain):
    """Top level is a BSON array {'0':rec, '1':rec, ...}; return it as a list."""
    doc, consumed = _parse_doc(plain, 0)
    if consumed != len(plain):
        raise ValueError('trailing bytes after BSON document: %d of %d consumed'
                         % (consumed, len(plain)))
    return [doc[k] for k in sorted(doc, key=int)]


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
_EPOCH = datetime.datetime(1, 1, 1)


def ticks_to_datetime(ticks):
    """.NET DateTime ticks (100 ns since 0001-01-01) -> naive datetime (as stored)."""
    return _EPOCH + datetime.timedelta(microseconds=ticks // 10)


def render_record_text(rec):
    ts = ticks_to_datetime(rec['Timestamp']).strftime('%d.%m.%Y %H:%M:%S')
    return (
        "VIN={VIN}\n"
        "{ts}: {Title} [{tag}]\n"
        "Address={Address}\n"
        "Headers={req}/{resp}\n"
        "OldData={old}\n"
        "NewData={new}\n"
    ).format(
        VIN=rec.get('VIN', ''),
        ts=ts,
        Title=rec.get('Title', ''),
        tag=rec.get('UserFriendlyValue', ''),
        Address=rec.get('Address', ''),
        req=rec.get('RequestHeader', ''),
        resp=rec.get('ResponseHeader', ''),
        old=rec.get('OldData', ''),
        new=rec.get('NewData', ''),
    )


def render_text(records):
    return "\n".join(render_record_text(r) for r in records) + "\n"


def render_json(records):
    def clean(rec):
        d = dict(rec)
        d['TimestampISO'] = ticks_to_datetime(rec['Timestamp']).isoformat()
        for k, v in list(d.items()):
            if isinstance(v, bytes):
                d[k] = v.hex().upper()
        return d
    return json.dumps([clean(r) for r in records], ensure_ascii=False, indent=2)


# --------------------------------------------------------------------------- #
def load_backup(path):
    raw = open(path, 'rb').read()
    params = (88, 1, 187, -1)
    plain = deobfuscate(raw, params)
    if not _looks_valid(plain, len(raw)):
        params = autodetect_params(raw)
        if params is None:
            raise SystemExit("Could not de-obfuscate %r: keystream not recognised." % path)
        plain = deobfuscate(raw, params)
    return plain, parse_bson_array(plain)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Unpack a Car Scanner coding backup (.bak).")
    ap.add_argument('input', help='path to the .bak file')
    ap.add_argument('-o', '--output', help='text output path (default: <input>.txt)')
    ap.add_argument('--json', dest='json_out', nargs='?', const='', default=None,
                    help='also write JSON (default path: <input>.json)')
    ap.add_argument('--raw', action='store_true', help='also write decoded BSON bytes')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args(argv)

    plain, records = load_backup(args.input)
    stem = os.path.splitext(args.input)[0]

    txt_path = args.output or (stem + '.txt')
    with open(txt_path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(render_text(records))

    outputs = [txt_path]
    if args.json_out is not None:
        json_path = args.json_out or (stem + '.json')
        with open(json_path, 'w', encoding='utf-8') as f:
            f.write(render_json(records))
        outputs.append(json_path)
    if args.raw:
        raw_path = stem + '.bson'
        with open(raw_path, 'wb') as f:
            f.write(plain)
        outputs.append(raw_path)

    if not args.quiet:
        print("Unpacked %d records from %s" % (len(records), args.input))
        for p in outputs:
            print("  wrote", p)
    return 0


if __name__ == '__main__':
    sys.exit(main())
