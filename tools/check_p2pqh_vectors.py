"""Independently check public P2PQH commitments and Bech32m encodings."""

import hashlib
import json
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[1] / "vectors"
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
SIZES = {1: 1312, 2: 1952, 3: 32, 17: 1345}


def decode(text):
    if not (text.isupper() or text.islower()) or not text.isascii():
        raise ValueError("mixed case or non-ASCII")
    hrp, _, data = text.lower().rpartition("1")
    if hrp not in ("dq", "tdq", "rdq") or len(data) != 61:
        raise ValueError("wrong network or payload size")
    symbols = [ALPHABET.index(c) for c in data]
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    acc = 1
    for value in values + symbols:
        top = acc >> 25
        acc = ((acc & 0x1FFFFFF) << 5) ^ value
        for i, generator in enumerate(GENERATORS):
            if top & (1 << i):
                acc ^= generator
    if acc != 0x2BC830A3:
        raise ValueError("checksum")
    # Version and algorithm are bytes in the 34-byte payload. The last
    # symbol contains three zero padding bits.
    bits = int("".join(f"{v:05b}" for v in symbols[:-6]), 2)
    raw = (bits >> 3).to_bytes(34, "big")
    if bits & 7 or raw[0] != 0 or raw[1] not in SIZES:
        raise ValueError("unsupported or noncanonical address")
    return hrp, raw[1], raw[2:]


def main():
    public = json.loads((VECTORS / "p2pqh_v1.json").read_text())
    derived = json.loads((VECTORS / "hd_pq_v1.json").read_text())["derived_addresses"]
    if not public["valid"] or not public["invalid"] or not derived:
        raise ValueError("empty corpus")
    for case in public["valid"] + derived:
        alg = case["alg_id"]
        digest = bytes.fromhex(case["pubkey_hash_hex"])
        if "pubkey_hex" in case:
            key = bytes.fromhex(case["pubkey_hex"])
            committed = hashlib.sha256(b"dogecoin-pq:p2pqh:v1\0" + bytes([alg]) + key)
            if len(key) != SIZES[alg] or committed.digest() != digest:
                raise ValueError(case["name"])
        addr = case.get("address") or case["p2pqh_address"]
        for spelling in (addr, addr.upper()):
            if decode(spelling) != (case["network"], alg, digest):
                raise ValueError(case["name"])
    for case in public["invalid"]:
        try:
            decode(case["address"])
        except ValueError:
            continue
        raise ValueError("unexpected acceptance of " + case["name"])
    print(f"Checked {len(public['valid'])} public keys, {len(derived)} HD addresses "
          f"and {len(public['invalid'])} invalid addresses")


if __name__ == "__main__":
    main()
