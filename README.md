# Car Scanner Coding Backup Unpacker

Decode and read **Car Scanner ELM OBD2** coding backup files (`.bak`) — the ones
created by *Coding & Service → Long coding → Backup*. It converts the obfuscated
binary backup into human‑readable text and structured JSON, fully offline, with
**no third‑party dependencies**.

🇺🇦 Українською: [README.uk.md](README.uk.md)

---

## The format

A Car Scanner coding `.bak` file is a **BSON document** (a BSON array of backup
records) wrapped in a light, position‑based byte obfuscation. Each record stores
one adaptation / coding value read from an ECU: `VIN`, timestamp, module title,
address (RDID), request/response CAN headers and the raw `OldData` / `NewData`
bytes.

### De‑obfuscation

The bytes are transformed with a position‑dependent **additive keystream**
(different for even and odd offsets):

```
key[i] = (88 + i)  mod 256      for even i
key[i] = (187 - i) mod 256      for odd  i

plain[i] = (cipher[i] - key[i]) mod 256
```

The result is standard BSON: the first 4 bytes are the document length (which
equals the file size), and it parses cleanly to the last byte. See
[How it works](#how-it-works-reverse-engineering) for how this was recovered.

---

## Requirements

- **Python 3.6+** — standard library only, nothing to `pip install`.

## Usage

```bash
python carscanner_unpack.py coding.bak                 # -> coding.txt
python carscanner_unpack.py coding.bak --json          # also coding.json
python carscanner_unpack.py coding.bak --raw           # also coding.bson (decoded BSON bytes)
python carscanner_unpack.py coding.bak -o result.txt   # custom text output path
```

### Text output

Mirrors the layout used by third‑party exports:

```
VIN=<vin_code>
10.10.2022 17:02:25: Резервная копия блока 03 $0E14 [BACKUP]
Address=0E14
Headers=713/77D
OldData=0707
NewData=
```

- `Headers` = `RequestHeader/ResponseHeader` (the CAN IDs).
- `Address` = the RDID (the *“Other identifier”* you enter in Car Scanner).
- `Long coding` is always the adaptation group at fixed address `$0600`.

### JSON output

Every field of every record, plus an ISO‑8601 timestamp, UTF‑8 preserved. Handy
for scripting, diffing two backups, or feeding into other tools.

> ⚠️ Decoded outputs (`.txt` / `.json`) contain your **VIN and full car
> configuration**. Treat them as personal data — they are git‑ignored by default.

---

## Restoring a value in Car Scanner

The backup stores the raw data exactly as it lives in the car. To write a value
back:

**Car Scanner → Coding & Service → Long coding →** pick the module → tick
**“Other identifier”** → enter the `Address` (the ODIS **RDID**) → **Update** to
read the current value → replace it with the `OldData` from the backup →
**Apply** to write. Long coding is the adaptation group at fixed address `0600`.

---

## How it works (reverse engineering)

1. The byte histogram was near‑uniform (all 256 values, very tight counts) →
   obfuscated/encrypted, not a plain binary structure.
2. Autocorrelation revealed a strong **period of 256 bytes**.
3. ASCII “leaks” over runs of zero plaintext exposed interleaved arithmetic
   ramps → an **affine keystream** with separate parameters for even/odd byte
   positions.
4. Brute‑forcing those parameters (maximizing the count of zero bytes) recovered
   `key[i]`; the decoded first 4 bytes then equalled the file size — the BSON
   length header — confirming the key was correct.
5. The plaintext parsed as BSON with fields
   `VIN, Title, Timestamp, Address, OldData, RequestHeader, ...` for all records.

The decoder is **self‑validating** (checks the length header and requires a full
BSON parse) and falls back to **auto‑detecting** the keystream constants if a
future file happens to use a different seed.

---

## Disclaimer

Unofficial community tool, **not affiliated with Car Scanner**. Coding and
adaptation changes to a vehicle carry real risk — use any recovered data at your
own risk. Provided for backup, inspection and educational purposes only.

## License

[MIT](LICENSE) © 2026 **MrGenom**. Free to use, modify and redistribute;
retaining the author’s copyright notice is required.
