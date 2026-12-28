"""Extract public SIGHASH_ALL fixtures from the pinned PR 12 data, offline.

Only understands the fixed two-input, two-output bare test cases at input 0.
This is a fixture generator, not a general transaction parser or wallet.
"""
import argparse
import hashlib
import json
from io import BytesIO
from pathlib import Path

SOURCE_SHA256 = "1765ba0e9d13339141f8f0ae3ab4b146da542407c3aa0db0ee7fc4e0e3a885b0"
CASES = {
    "ML-DSA-44, bare output": ("ml44", 2420),
    "ML-DSA-87, bare output": ("ml87", 4627),
    "SLH-DSA-SHA2-128s, bare output": ("slh128s", 7856),
}


def sha(data):
    return hashlib.sha256(data).digest()


def read(stream, count):
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("truncated fixture")
    return data


def compact(stream):
    n = read(stream, 1)[0]
    if n < 253:
        return n
    if n == 253:
        return int.from_bytes(read(stream, 2), "little")
    raise ValueError("unexpected compact size")


def unpack_pushes(script):
    stream = BytesIO(script)
    result = bytearray()
    while stream.tell() < len(script):
        code = read(stream, 1)[0]
        if code <= 75:
            size = code
        elif code in (76, 77):
            size = int.from_bytes(read(stream, code - 75), "little")
        else:
            raise ValueError("unexpected push")
        result.extend(read(stream, size))
    return bytes(result)


def extract(row, sig_len):
    _, flags, prevouts, raw, expected = row
    tx = BytesIO(bytes.fromhex(raw))
    version = read(tx, 4)
    if flags or expected != "OK" or compact(tx) != 2 or len(prevouts) != 2:
        raise ValueError("unexpected spend fixture")
    points, sequences, scripts = [], [], []
    for _ in prevouts:
        points.append(read(tx, 36))
        scripts.append(read(tx, compact(tx)))
        sequences.append(read(tx, 4))
    if compact(tx) != 2:
        raise ValueError("expected two outputs")
    output_start = tx.tell()
    for _ in range(2):
        read(tx, 8)
        read(tx, compact(tx))
    outputs = tx.getvalue()[output_start:tx.tell()]
    locktime = read(tx, 4)
    if tx.read():
        raise ValueError("trailing transaction data")

    amounts = b"".join(amount.to_bytes(8, "little") for amount, _ in prevouts)
    locks = [bytes.fromhex(script) for _, script in prevouts]
    if len(locks[0]) < 34 or any(len(lock) >= 253 for lock in locks):
        raise ValueError("unexpected prevout script length")
    encoded = [bytes([len(script)]) + script for script in locks]
    data = unpack_pushes(scripts[0])
    if len(data) <= sig_len + 1 or data[sig_len] != 1 or locks[0][0] != 33:
        raise ValueError("expected SIGHASH_ALL and a 33-byte commitment")
    tag = sha(b"DogecoinPQSighash")
    # Epoch 0, type ALL, spend type 0, input index 0. Bare scriptCode = prevout script.
    digest = sha(tag * 2 + b"\x00\x01" + version + locktime
                 + sha(b"".join(points)) + sha(amounts) + sha(b"".join(encoded))
                 + sha(b"".join(sequences)) + sha(outputs) + bytes(5) + sha(encoded[0]))
    return {"commitment": locks[0][1:34].hex(), "digest": digest.hex(),
            "public_key": data[sig_len + 1:].hex(), "signature": data[:sig_len].hex()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output_directory", type=Path)
    args = parser.parse_args()
    raw = args.source.read_bytes()
    if sha(raw).hex() != SOURCE_SHA256:
        parser.error("input does not match the pinned spends.json")
    rows = {row[0]: row for row in json.loads(raw)}
    args.output_directory.mkdir(parents=True, exist_ok=True)
    for label, (name, size) in CASES.items():
        proof = extract(rows[label], size)
        path = args.output_directory / (name + ".json")
        path.write_text(json.dumps(proof, indent=2) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
