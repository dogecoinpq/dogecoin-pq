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


def bech32m_decode_raw(text):
    if not (text.isupper() or text.islower()) or not text.isascii():
        raise ValueError("mixed case or non-ASCII")
    hrp, _, data = text.lower().rpartition("1")
    if not hrp or len(data) < 7:
        raise ValueError("malformed bech32m")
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
    return hrp, symbols[:-6]


def decode(text):
    hrp, payload_syms = bech32m_decode_raw(text)
    if hrp not in ("dq", "tdq", "rdq") or len(payload_syms) != 55:
        raise ValueError("wrong network or payload size")
    # Version and algorithm are bytes in the 34-byte payload. The last
    # symbol contains three zero padding bits.
    bits = int("".join(f"{v:05b}" for v in payload_syms), 2)
    raw = (bits >> 3).to_bytes(34, "big")
    if bits & 7 or raw[0] != 0 or raw[1] not in SIZES:
        raise ValueError("unsupported or noncanonical address")
    return hrp, raw[1], raw[2:]


def decode_dip360_regtest(text):
    hrp, payload_syms = bech32m_decode_raw(text)
    if hrp != "rdpq" or len(payload_syms) != 53:
        raise ValueError("wrong dip360 hrp or payload size")
    ver = payload_syms[0]
    if ver not in (2, 3):
        raise ValueError("unsupported dip360 witness version")
    # 52 5-bit symbols = 260 bits = 32 bytes (256 bits) + 4 zero padding bits.
    bits = int("".join(f"{v:05b}" for v in payload_syms[1:]), 2)
    if bits & 0xF:
        raise ValueError("non-zero dip360 bech32m padding")
    program = (bits >> 4).to_bytes(32, "big")
    if program == b"\x00" * 32:
        raise ValueError("zero dip360 program")
    return ver, program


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


def dip360_sighash(version, locktime, inputs, outputs, index, kind):
    tag = hashlib.sha256(b"DogecoinPQSighash").digest()
    h = hashlib.sha256()
    h.update(tag + tag + bytes([0x00, kind]))
    h.update(struct.pack("<II", version, locktime))
    if (kind & 0x80) == 0:
        h.update(hashlib.sha256(b"".join(p["outpoint"] for p in inputs)).digest())
        h.update(hashlib.sha256(b"".join(struct.pack("<Q", p["koinu"]) for p in inputs)).digest())
        h.update(hashlib.sha256(b"".join(compact_size(len(p["script"])) + p["script"] for p in inputs)).digest())
        h.update(hashlib.sha256(b"".join(struct.pack("<I", p["sequence"]) for p in inputs)).digest())
    if (kind & 3) == 1:
        h.update(hashlib.sha256(b"".join(outputs)).digest())
    h.update(b"\x00")
    cur = inputs[index]
    cur_script = compact_size(len(cur["script"])) + cur["script"]
    if (kind & 0x80) != 0:
        h.update(cur["outpoint"])
        h.update(struct.pack("<Q", cur["koinu"]))
        h.update(cur_script)
        h.update(struct.pack("<I", cur["sequence"]))
    else:
        h.update(struct.pack("<I", index))
    if (kind & 3) == 3:
        h.update(hashlib.sha256(outputs[index]).digest())
    h.update(hashlib.sha256(cur_script).digest())
    return h.digest()


def read_compact_size(buf, pos):
    if pos >= len(buf):
        raise ValueError("unexpected EOF in CompactSize")
    first = buf[pos]
    pos += 1
    if first < 0xFD:
        return first, pos
    if first == 0xFD:
        val = struct.unpack_from("<H", buf, pos)[0]
        if val < 0xFD:
            raise ValueError("non-minimal CompactSize")
        return val, pos + 2
    if first == 0xFE:
        val = struct.unpack_from("<I", buf, pos)[0]
        if val <= 0xFFFF:
            raise ValueError("non-minimal CompactSize")
        return val, pos + 4
    raise ValueError("unsupported 64-bit CompactSize")


def check_dip360_regtest():
    rows = json.loads((VECTORS / "dip360_regtest.json").read_text())
    if not rows:
        raise ValueError("empty dip360_regtest.json")
    for row in rows:
        want = (row["version"], bytes.fromhex(row["program"]))
        for spelling in (row["address"], row["address"].upper()):
            if decode_dip360_regtest(spelling) != want:
                raise ValueError("dip360_regtest mismatch: " + row["address"])
    return len(rows)


def check_dip360_digest():
    v = json.loads((VECTORS / "dip360_digest.json").read_text())
    hashes = v["hashes"]
    if len(hashes) != 24:
        raise ValueError("expected 24 dip360 digest vectors")
    outputs = [struct.pack("<Q", 50 + i) + bytes([1, 0x51 + i]) for i in range(2)]
    k = 0
    for ver in (2, 3):
        inputs = [
            {
                "outpoint": bytes([1 + i]) * 32 + struct.pack("<I", 3 + i),
                "koinu": 100 + i,
                "script": bytes([0x50 + ver, 32]) + bytes([0x61 + i]) * 32,
                "sequence": 10 + i,
            }
            for i in range(2)
        ]
        for idx in (0, 1):
            for kind in (1, 2, 3, 129, 130, 131):
                got = dip360_sighash(2, 42, inputs, outputs, idx, kind).hex()
                if got != hashes[k]:
                    raise ValueError(f"dip360_digest mismatch at index {k}")
                k += 1
    return len(hashes)


def check_dip360_interop():
    v = json.loads((VECTORS / "dip360_interop.json").read_text())
    raw = bytes.fromhex(v["wire_hex"])
    base = bytes.fromhex(v["stripped_hex"])
    if len(raw) != v["bytes"] or v["program_version"] != 3:
        raise ValueError("dip360_interop layout")
    version = struct.unpack_from("<I", raw, 0)[0]
    if raw[4:6] != b"\x00\x01":
        raise ValueError("dip360_interop missing SegWit marker/flag")
    pos = 6
    in_count, pos = read_compact_size(raw, pos)
    if in_count != len(v["prevouts"]):
        raise ValueError("dip360_interop input count mismatch")
    inputs = []
    for i in range(in_count):
        outpoint = raw[pos:pos + 36]
        pos += 36
        script_len, pos = read_compact_size(raw, pos)
        if script_len != 0:
            raise ValueError("dip360_interop non-empty scriptSig")
        seq = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        prev = v["prevouts"][i]
        if outpoint != bytes.fromhex(prev["outpoint_wire"]):
            raise ValueError("dip360_interop outpoint mismatch")
        inputs.append({
            "outpoint": outpoint,
            "koinu": prev["koinu"],
            "script": bytes.fromhex(prev["script_hex"]),
            "sequence": seq,
        })
    out_count, pos = read_compact_size(raw, pos)
    outputs = []
    total_out = 0
    for _ in range(out_count):
        start = pos
        val = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        slen, pos = read_compact_size(raw, pos)
        pos += slen
        outputs.append(raw[start:pos])
        total_out += val
    body_end = pos
    # External DIP-360 draft profile sizes & units (isolated from local pkg/pqc).
    profiles = {1: (1312, 2420, 3), 2: (2592, 4627, 5), 3: (32, 7856, 20)}
    total_units = 0
    stacks = []
    for i in range(in_count):
        items, pos = read_compact_size(raw, pos)
        if items != 3:
            raise ValueError("dip360_interop witness stack count")
        stack = []
        for _ in range(3):
            ilen, pos = read_compact_size(raw, pos)
            stack.append(raw[pos:pos + ilen])
            pos += ilen
        if len(stack[2]) != 1 or stack[2][0] not in profiles:
            raise ValueError("dip360_interop unsupported draft algorithm")
        pk_len, sig_len, units = profiles[stack[2][0]]
        if len(stack[0]) != sig_len + 1 or len(stack[1]) != pk_len:
            raise ValueError("dip360_interop witness item length")
        program = inputs[i]["script"]
        if len(program) != 34 or program[:2] != bytes([0x50 + v["program_version"], 32]):
            raise ValueError("dip360_interop spent program header")
        if hashlib.sha256(stack[2] + stack[1]).digest() != program[2:]:
            raise ValueError("dip360_interop commitment mismatch")
        total_units += units
        stacks.append(stack)
    if pos + 4 != len(raw):
        raise ValueError("dip360_interop trailing bytes")
    locktime = struct.unpack_from("<I", raw, pos)[0]
    rebuilt_base = raw[:4] + raw[6:body_end] + raw[pos:]
    if rebuilt_base != base:
        raise ValueError("dip360_interop stripped_hex mismatch")
    weight = len(raw) + 3 * len(base)
    vbytes = (weight + 3) // 4
    fee = sum(p["koinu"] for p in inputs) - total_out
    if (weight != v["weight"] or vbytes != v["vbytes"]
            or total_units != v["units"] or fee != v["fee_koinu"]):
        raise ValueError("dip360_interop accounting mismatch")
    if dsha256(base)[::-1].hex() != v["txid"] or dsha256(raw)[::-1].hex() != v["wtxid"]:
        raise ValueError("dip360_interop txid/wtxid mismatch")
    for i in range(in_count):
        kind = stacks[i][0][-1]
        got = dip360_sighash(version, locktime, inputs, outputs, i, kind).hex()
        if got != v["prevouts"][i]["sighash"]:
            raise ValueError(f"dip360_interop sighash mismatch at input {i}")
    # Independent legacy P2PKH SIGHASH_ALL control check on stripped transaction.
    leg = v["legacy_control"]
    code = bytes.fromhex(leg["script_hex"])
    if len(code) != 25 or len(leg["sighash_all"]) != in_count:
        raise ValueError("dip360_interop legacy_control layout")
    for i, script_pos in enumerate((41, 82)):
        pre = base[:script_pos] + bytes([len(code)]) + code + base[script_pos + 1:] + struct.pack("<I", 1)
        if dsha256(pre).hex() != leg["sighash_all"][i]:
            raise ValueError(f"dip360_interop legacy control mismatch at input {i}")
    return in_count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl-oracle", type=Path)
    args = parser.parse_args()
    check_message(args.openssl_oracle)
    check_hybrid()
    mig_valid, mig_invalid = check_migration()
    txv3_cases = check_txv3()
    check_psbt_pq()
    dip360_addrs = check_dip360_regtest()
    dip360_digests = check_dip360_digest()
    dip360_inputs = check_dip360_interop()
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
        f"{mig_valid}+{mig_invalid} migration vectors, {txv3_cases} txv3 sighashes, psbt_pq_v1, "
        f"{dip360_addrs} dip360 regtest addresses, {dip360_digests} dip360 digests, "
        f"and {dip360_inputs}-input dip360 interop tx (10/10 vector files)"
    )


if __name__ == "__main__":
    main()
