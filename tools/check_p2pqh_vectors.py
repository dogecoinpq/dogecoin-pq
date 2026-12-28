"""Independently check public P2PQH commitments and Bech32m encodings."""

import argparse
import base64
import hashlib
import hmac
import struct
import subprocess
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


def check_generation(oracle, hd):
    """Reproduce the four published paths independently of Go."""
    if hd["master_salt"] != "dogecoin-pq:hd-master:v1" or hd["derive_domain"] != "dogecoin-pq:hd-derive:v1":
        raise ValueError("unexpected HD domain")
    seed = bytes.fromhex(hd["public_test_seed_hex"])
    prk = hmac.digest(b"dogecoin-pq:hd-master:v1", seed, "sha256")
    if hashlib.sha256(prk).hexdigest() != hd["prk_sha256_hex"]:
        raise ValueError("HD extract mismatch")

    def counted(data):
        return bytes([len(data)]) + data

    for case in hd["derived_addresses"]:
        alg = case["alg_id"]
        path = counted(case["network"].encode("ascii")) + struct.pack(
            ">BIII", alg, case["account"], case["change"], case["index"]
        )

        def public_key(name, role, size=32, suffix=b""):
            info = b"dogecoin-pq:hd-derive:v1\0" + path + counted(role) + suffix
            first = hmac.digest(prk, info + b"\x01", "sha256")
            material = first + hmac.digest(prk, first + info + b"\x02", "sha256")
            return subprocess.check_output([oracle, name], input=material[:size])

        if alg in (1, 17):
            pub = public_key("ML-DSA-44", b"mldsa44")
            if alg == 17:
                # Counter zero is valid for the published Hybrid fixture.
                ec = public_key("secp256k1", b"secp256k1", suffix=b"\0")
                if ec != bytes.fromhex(case["ecdsa_pubkey_hex"]):
                    raise ValueError("Hybrid public key mismatch")
                pub = ec + pub
        elif alg == 2:
            pub = public_key("ML-DSA-65", b"mldsa65")
        elif alg == 3:
            pub = public_key("SLH-DSA-SHA2-128s", b"slhdsa128s", 48)
        else:
            raise ValueError("unsupported HD profile")
        digest = hashlib.sha256(b"dogecoin-pq:p2pqh:v1\0" + bytes([alg]) + pub)
        if len(pub) != SIZES[alg] or digest.digest() != bytes.fromhex(case["pubkey_hash_hex"]):
            raise ValueError(case["name"])
        print("OpenSSL public key matches", case["name"])


def check_message(oracle):
    case = json.loads((VECTORS / "message_v1.json").read_text())
    proof = base64.b64decode(case["proof_base64"], validate=True)
    if len(proof) != 6 + 1312 + 2420 or proof[:6] != b"DPQM\x01\x01":
        raise ValueError("unexpected ML-DSA-44 proof layout")
    key = proof[6:6 + 1312]
    commitment = hashlib.sha256(b"dogecoin-pq:p2pqh:v1\0\x01" + key).digest()
    if case["network"] != "rdq" or decode(case["address"]) != ("rdq", 1, commitment):
        raise ValueError("message address")
    msg = bytes.fromhex(case["message_hex"])
    framed = (b"dogecoin-pq:message:v1\0\x03rdq\0\x01" + commitment
              + struct.pack(">I", len(msg)) + msg)
    if framed != bytes.fromhex(case["transcript_hex"]):
        raise ValueError("message transcript")
    if oracle:
        for data, expected in [(framed, 0), (framed[:-1] + bytes([framed[-1] ^ 1]), 1)]:
            result = subprocess.run([oracle.resolve(), "--verify-message"], input=proof[6:] + data)
            if result.returncode != expected:
                raise ValueError("OpenSSL message verification mismatch")
        print("OpenSSL verified the ML-DSA-44 message and rejected a modified message")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl-oracle", type=Path)
    args = parser.parse_args()
    check_message(args.openssl_oracle)
    public = json.loads((VECTORS / "p2pqh_v1.json").read_text())
    hd = json.loads((VECTORS / "hd_pq_v1.json").read_text())
    derived = hd["derived_addresses"]
    if args.openssl_oracle:
        check_generation(args.openssl_oracle.resolve(), hd)
    if not public["valid"] or not public["invalid"] or not derived:
        raise ValueError("empty corpus")
    for case in public["valid"] + derived:
        alg = case["alg_id"]
        digest = bytes.fromhex(case["pubkey_hash_hex"])
        key_hex = case.get("pubkey_hex") or case.get("slhdsa_pubkey_hex")
        if key_hex:
            key = bytes.fromhex(key_hex)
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
