"""Independently check all public cross-language JSON vectors in vectors/."""

import argparse
import base64
import hashlib
import hmac
import json
import struct
import subprocess
from pathlib import Path

VECTORS = Path(__file__).resolve().parents[1] / "vectors"
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
GENERATORS = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
SIZES = {1: 1312, 2: 1952, 3: 32, 17: 1345}
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
LEGACY_VERSIONS = {
    "dq": {0x1E, 0x16},
    "tdq": {0x71, 0xC4},
    "rdq": {0x6F, 0xC4},
}
PSBT_NET_BYTE = {"dq": 0x00, "tdq": 0x01, "rdq": 0x02}


def dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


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


def decode_base58check(addr):
    if not addr or not addr.isascii():
        raise ValueError("empty or non-ASCII legacy address")
    num = 0
    for ch in addr:
        idx = B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 char")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    leading = len(addr) - len(addr.lstrip("1"))
    raw = (b"\x00" * leading) + raw
    if len(raw) != 25:
        raise ValueError("unexpected legacy address length")
    if dsha256(raw[:21])[:4] != raw[21:]:
        raise ValueError("bad base58check checksum")
    return raw[0], raw[1:21]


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


def check_hybrid():
    v = json.loads((VECTORS / "hybrid_v1.json").read_text())
    if v["alg_id"] != 17:
        raise ValueError("hybrid_v1 alg_id must be 17")
    ctx = v["context"].encode("ascii")
    msg = bytes.fromhex(v["message_hex"])
    pub = bytes.fromhex(v["pubkey_hex"])
    sig = bytes.fromhex(v["signature_hex"])
    if len(pub) != 33 + 1312 or pub[0] not in (2, 3):
        raise ValueError("hybrid_v1 pubkey layout")
    if len(sig) != 64 + 2420:
        raise ValueError("hybrid_v1 signature layout")
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    if not (0 < r < SECP256K1_N and 0 < s <= SECP256K1_N // 2):
        raise ValueError("hybrid_v1 ECDSA scalar out of canonical low-S bounds")
    prehash = hashlib.sha256(b"dogecoin-pq:hybrid-ecdsa:v1\x00" + bytes([len(ctx)]) + ctx + msg).hexdigest()
    if prehash != v["ecdsa_digest_hex"]:
        raise ValueError("hybrid_v1 ecdsa_digest_hex mismatch")


def check_migration():
    v = json.loads((VECTORS / "migration_v1.json").read_text())
    if v["commit_domain"] != "dogecoin-pq:migrate-commit:v1" or v["op_return_prefix"] != "DPQ1":
        raise ValueError("unexpected migration_v1 header")

    def compute_commit(intent):
        net, _, _ = decode(intent["dest_pq_address"])
        ver, _ = decode_base58check(intent["legacy_address"])
        if ver not in LEGACY_VERSIONS[net]:
            raise ValueError("legacy network mismatch")
        txid = bytes.fromhex(intent["utxo"]["txid"])
        if len(txid) != 32:
            raise ValueError("txid must be 32 bytes")
        salt = bytes.fromhex(intent["salt_hex"])
        if len(salt) != 32:
            raise ValueError("salt must be 32 bytes")
        h = hashlib.sha256()
        h.update(b"dogecoin-pq:migrate-commit:v1\x00")
        leg = intent["legacy_address"].encode("ascii")
        dest = intent["dest_pq_address"].encode("ascii")
        h.update(struct.pack("<I", len(leg)) + leg)
        h.update(struct.pack("<I", len(dest)) + dest)
        h.update(txid)
        h.update(struct.pack("<I", intent["utxo"]["vout"]))
        h.update(salt)
        return h.digest()

    for case in v["valid"]:
        commit = compute_commit(case["intent"])
        if commit.hex() != case["commit_hash_hex"]:
            raise ValueError("migration commit mismatch: " + case["name"])
        if (b"DPQ1" + commit).hex() != case["op_return_payload_hex"]:
            raise ValueError("migration op_return mismatch: " + case["name"])
    for case in v["invalid"]:
        try:
            compute_commit(case["intent"])
        except ValueError:
            continue
        raise ValueError("migration accepted invalid case: " + case["name"])
    return len(v["valid"]), len(v["invalid"])


def serialize_stripped_v3(version, inputs, outputs, locktime):
    out = bytearray(struct.pack("<i", version))
    out += compact_size(len(inputs))
    for inp in inputs:
        out += bytes.fromhex(inp["prev_txid_wire_hex"])
        out += struct.pack("<I", inp["prev_vout"])
        out += b"\x00"  # empty scriptSig
        out += struct.pack("<I", inp["sequence"])
    out += compact_size(len(outputs))
    for txo in outputs:
        spk = bytes.fromhex(txo["script_pubkey_hex"])
        out += struct.pack("<q", txo["value_koinu"])
        out += compact_size(len(spk)) + spk
    out += struct.pack("<I", locktime)
    return bytes(out)


def check_txv3():
    v = json.loads((VECTORS / "txv3_v1.json").read_text())
    if v["sighash_tag"] != "dogecoin-pq:sighash:v3":
        raise ValueError("unexpected txv3 sighash_tag")
    tx = v["tx"]
    stripped = serialize_stripped_v3(tx["version"], tx["inputs"], tx["outputs"], tx["locktime"])
    if stripped.hex() != tx["stripped_hex"]:
        raise ValueError("txv3 stripped_hex mismatch")
    if dsha256(stripped).hex() != tx["txid_wire_hex"]:
        raise ValueError("txv3 txid_wire_hex mismatch")

    h_prev = hashlib.sha256(b"".join(
        bytes.fromhex(i["prev_txid_wire_hex"]) + struct.pack("<I", i["prev_vout"])
        for i in tx["inputs"]
    )).digest()
    h_amt = hashlib.sha256(b"".join(
        struct.pack("<q", p["value_koinu"]) for p in tx["prevouts"]
    )).digest()
    h_spk = hashlib.sha256(b"".join(
        compact_size(len(bytes.fromhex(p["script_pubkey_hex"]))) + bytes.fromhex(p["script_pubkey_hex"])
        for p in tx["prevouts"]
    )).digest()
    h_seq = hashlib.sha256(b"".join(
        struct.pack("<I", i["sequence"]) for i in tx["inputs"]
    )).digest()
    enc_outs = [
        struct.pack("<q", o["value_koinu"])
        + compact_size(len(bytes.fromhex(o["script_pubkey_hex"])))
        + bytes.fromhex(o["script_pubkey_hex"])
        for o in tx["outputs"]
    ]
    h_outs = hashlib.sha256(b"".join(enc_outs)).digest()
    tag = hashlib.sha256(b"dogecoin-pq:sighash:v3").digest()
    zero32 = b"\x00" * 32

    for case in v["sighash_cases"]:
        idx = case["input_index"]
        sh = case["sighash_type"]
        acp = (sh & 0x80) != 0
        base = sh & 0x1F
        hp = zero32 if acp else h_prev
        ha = zero32 if acp else h_amt
        hs = zero32 if acp else h_spk
        hq = zero32 if (acp or base == 3) else h_seq
        ho = hashlib.sha256(enc_outs[idx]).digest() if base == 3 else h_outs
        h = hashlib.sha256()
        h.update(tag + tag + bytes([0x00, sh]))
        h.update(struct.pack("<iI", tx["version"], tx["locktime"]))
        h.update(hp + ha + hs + hq + ho)
        h.update(struct.pack("<I", idx))
        h.update(bytes.fromhex(tx["inputs"][idx]["prev_txid_wire_hex"]))
        h.update(struct.pack("<I", tx["inputs"][idx]["prev_vout"]))
        h.update(struct.pack("<q", tx["prevouts"][idx]["value_koinu"]))
        h.update(bytes([case["alg_id"]]))
        if h.hexdigest() != case["digest_hex"]:
            raise ValueError("txv3 sighash mismatch: " + case["name"])

    cb = v["coinbase_commitment"]
    level = [bytes.fromhex(x) for x in cb["tx_wtxids_wire_hex"]]
    level[0] = zero32
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    if level[0].hex() != cb["witness_merkle_root_hex"]:
        raise ValueError("txv3 witness_merkle_root_hex mismatch")
    nonce = bytes.fromhex(cb["nonce_hex"])
    commit_script = b"\x6a\x24dpqw" + dsha256(level[0] + nonce)
    if commit_script.hex() != cb["commitment_script_hex"]:
        raise ValueError("txv3 commitment_script_hex mismatch")
    return len(v["sighash_cases"])


def check_psbt_pq():
    v = json.loads((VECTORS / "psbt_pq_v1.json").read_text())
    if v["magic_ascii"] != "DPQP" or v["format_version"] != 1 or v["envelope_id_domain"] != "dogecoin-pq:psbt-pq:v1":
        raise ValueError("unexpected psbt_pq_v1 header")
    net_byte = PSBT_NET_BYTE[v["network"]]
    stripped = serialize_stripped_v3(3, v["inputs"], v["outputs"], v["locktime"])

    # Independent EnvelopeID check
    eh = hashlib.sha256()
    eh.update(b"dogecoin-pq:psbt-pq:v1\x00" + bytes([net_byte]))
    eh.update(compact_size(len(stripped)) + stripped)
    for inp in v["inputs"]:
        spk = bytes.fromhex(inp["prevout_script_pubkey_hex"])
        eh.update(struct.pack("<q", inp["prevout_value_koinu"]) + compact_size(len(spk)) + spk)
    exp = v["expected"]
    if eh.hexdigest() != exp["envelope_id_hex"]:
        raise ValueError("psbt_pq_v1 envelope_id_hex mismatch")

    # Independent binary unsigned wire framing check
    def enc_origin(orig):
        b = bytearray(bytes.fromhex(orig["master_fingerprint_hex"]))
        b.append(orig["alg_id"])
        b.append(len(orig["path"]))
        for elem in orig["path"]:
            b += struct.pack("<I", elem)
        return bytes(b)

    wire = bytearray(b"DPQP" + bytes([1, net_byte]))
    wire += compact_size(len(stripped)) + stripped
    for inp in v["inputs"]:
        spk = bytes.fromhex(inp["prevout_script_pubkey_hex"])
        wire += struct.pack("<q", inp["prevout_value_koinu"]) + compact_size(len(spk)) + spk
        wire.append(inp["sighash_type"])
        if "origin" in inp:
            wire.append(1)
            wire += enc_origin(inp["origin"])
        else:
            wire.append(0)
        wire.append(0)  # unsigned (no partial signature)
    for out in v["outputs"]:
        if "change_origin" in out:
            wire.append(1)
            wire += enc_origin(out["change_origin"])
        else:
            wire.append(0)

    if len(wire) != exp["unsigned_wire_bytes"] or wire.hex() != exp["unsigned_wire_hex"]:
        raise ValueError("psbt_pq_v1 unsigned_wire_hex mismatch")
    if base64.b64encode(wire).decode("ascii") != exp["unsigned_base64"]:
        raise ValueError("psbt_pq_v1 unsigned_base64 mismatch")

    tot_in = sum(i["prevout_value_koinu"] for i in v["inputs"])
    tot_out = sum(o["value_koinu"] for o in v["outputs"])
    declared_chg = sum(o["value_koinu"] for o in v["outputs"] if "change_origin" in o)
    if (tot_in != exp["total_input_koinu"]
            or tot_out != exp["total_output_koinu"]
            or tot_in - tot_out != exp["fee_koinu"]
            or declared_chg != exp["unverified_declared_change_koinu"]
            or tot_out != exp["conservative_external_output_koinu"]):
        raise ValueError("psbt_pq_v1 accounting mismatch")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl-oracle", type=Path)
    args = parser.parse_args()
    check_message(args.openssl_oracle)
    check_hybrid()
    mig_valid, mig_invalid = check_migration()
    txv3_cases = check_txv3()
    check_psbt_pq()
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
    print(
        f"Checked {len(public['valid'])} public keys, {len(derived)} HD addresses, "
        f"{len(public['invalid'])} invalid addresses, hybrid_v1, "
        f"{mig_valid}+{mig_invalid} migration vectors, {txv3_cases} txv3 sighashes, and psbt_pq_v1"
    )


if __name__ == "__main__":
    main()
