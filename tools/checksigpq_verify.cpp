// Independent C++17 + OpenSSL 3.5+ verifier for pinned upstream dogecoin/dips#12
// (OP_CHECKSIGPQ) fixtures, Bare/P2SH canonical script templates, and DogecoinPQSighash.
//
// Strictly isolated from local dogecoin-pq algorithm IDs and contexts:
//   - Draft IDs: 0x02 SLH-DSA-SHA2-128s, 0x03 ML-DSA-44, 0x05 ML-DSA-87
//   - Commitment: alg_id (1B) || SHA256(pubkey) (32B)
//   - Context: "dogecoin-checksigpq-v1"
//   - Sighash tag: SHA256("DogecoinPQSighash")
//
// Modes:
//   --verify-sig   : reads 4 hex lines (commitment, digest, pubkey, sig) from stdin
//   --verify-input : reads input_index, raw_tx_hex, prevout_count, and N "<koinu> <spk_hex>" lines
//
// Exit codes:
//   0 : valid
//   1 : rejected (invalid commitment, template, sighash, or signature)
//   2 : malformed stdin / CLI usage
//   3 : internal OpenSSL error
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/sha.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr size_t kMaxBytes = 1000000;
constexpr char kDraftContext[] = "dogecoin-checksigpq-v1";
constexpr char kSigHashTagStr[] = "DogecoinPQSighash";

struct DraftAlg {
    uint8_t id;
    const char* openssl_name;
    size_t pubkey_len;
    size_t sig_len;
};

bool lookup_alg(uint8_t id, DraftAlg& out) {
    switch (id) {
        case 0x02:
            out = {0x02, "SLH-DSA-SHA2-128s", 32, 7856};
            return true;
        case 0x03:
            out = {0x03, "ML-DSA-44", 1312, 2420};
            return true;
        case 0x05:
            out = {0x05, "ML-DSA-87", 2592, 4627};
            return true;
        default:
            return false;
    }
}

bool decode_hex(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::array<uint8_t, 32> sha256_bytes(const uint8_t* data, size_t len) {
    std::array<uint8_t, 32> out{};
    SHA256(data, len, out.data());
    return out;
}

// Self-contained standard RIPEMD-160 (avoids OpenSSL 3.x legacy-provider dependency).
std::array<uint8_t, 20> ripemd160_bytes(const uint8_t* data, size_t len) {
    auto rol = [](uint32_t x, uint32_t n) -> uint32_t {
        return (x << n) | (x >> (32 - n));
    };
    auto f = [](int j, uint32_t x, uint32_t y, uint32_t z) -> uint32_t {
        if (j < 16) return x ^ y ^ z;
        if (j < 32) return (x & y) | (~x & z);
        if (j < 48) return (x | ~y) ^ z;
        if (j < 64) return (x & z) | (y & ~z);
        return x ^ (y | ~z);
    };
    static constexpr uint32_t kL[5] = {0x00000000u, 0x5a827999u, 0x6ed9eba1u, 0x8f1bbcdcu, 0xa953fd4eu};
    static constexpr uint32_t kR[5] = {0x50a28be6u, 0x5c4dd124u, 0x6d703ef3u, 0x7a6d76e9u, 0x00000000u};
    static constexpr uint8_t rL[80] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13};
    static constexpr uint8_t rR[80] = {
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11};
    static constexpr uint8_t sL[80] = {
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6};
    static constexpr uint8_t sR[80] = {
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11};

    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0x00);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8;
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<uint8_t>((bit_len >> (8 * i)) & 0xff));

    uint32_t h0 = 0x67452301u, h1 = 0xefcdab89u, h2 = 0x98badcfeu, h3 = 0x10325476u, h4 = 0xc3d2e1f0u;
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t x[16];
        for (int i = 0; i < 16; ++i) {
            size_t p = off + static_cast<size_t>(i) * 4;
            x[i] = static_cast<uint32_t>(msg[p]) |
                   (static_cast<uint32_t>(msg[p + 1]) << 8) |
                   (static_cast<uint32_t>(msg[p + 2]) << 16) |
                   (static_cast<uint32_t>(msg[p + 3]) << 24);
        }
        uint32_t al = h0, bl = h1, cl = h2, dl = h3, el = h4;
        uint32_t ar = h0, br = h1, cr = h2, dr = h3, er = h4;
        for (int j = 0; j < 80; ++j) {
            uint32_t tl = rol(al + f(j, bl, cl, dl) + x[rL[j]] + kL[j / 16], sL[j]) + el;
            al = el; el = dl; dl = rol(cl, 10); cl = bl; bl = tl;
            uint32_t tr = rol(ar + f(79 - j, br, cr, dr) + x[rR[j]] + kR[j / 16], sR[j]) + er;
            ar = er; er = dr; dr = rol(cr, 10); cr = br; br = tr;
        }
        uint32_t t = h1 + cl + dr;
        h1 = h2 + dl + er;
        h2 = h3 + el + ar;
        h3 = h4 + al + br;
        h4 = h0 + bl + cr;
        h0 = t;
    }
    std::array<uint8_t, 20> out{};
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>(hs[i] & 0xff);
        out[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 8) & 0xff);
        out[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 16) & 0xff);
        out[i * 4 + 3] = static_cast<uint8_t>((hs[i] >> 24) & 0xff);
    }
    return out;
}

int verify_draft_sig(const std::vector<uint8_t>& commitment,
                     const std::array<uint8_t, 32>& digest,
                     const std::vector<uint8_t>& pubkey,
                     const std::vector<uint8_t>& sig) {
    if (commitment.size() != 33) return 1;
    DraftAlg alg{};
    if (!lookup_alg(commitment[0], alg)) return 1;
    if (pubkey.size() != alg.pubkey_len || sig.size() != alg.sig_len) return 1;

    auto pk_hash = sha256_bytes(pubkey.data(), pubkey.size());
    if (CRYPTO_memcmp(pk_hash.data(), commitment.data() + 1, 32) != 0) return 1;

    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, alg.openssl_name, nullptr, pubkey.data(), pubkey.size()),
        EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> mctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !mctx) return 3;

    unsigned char ctx_buf[sizeof(kDraftContext) - 1];
    std::memcpy(ctx_buf, kDraftContext, sizeof(ctx_buf));
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("context-string", ctx_buf, sizeof(ctx_buf)),
        OSSL_PARAM_construct_end()};
    if (EVP_DigestVerifyInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) != 1) {
        return 3;
    }
    int ok = EVP_DigestVerify(mctx.get(), sig.data(), sig.size(), digest.data(), digest.size());
    if (ok == 1) return 0;
    if (ok == 0) return 1;
    return 3;
}

struct Cursor {
    const uint8_t* ptr;
    size_t rem;

    bool take(size_t n, std::vector<uint8_t>& out) {
        if (n > rem) return false;
        out.assign(ptr, ptr + n);
        ptr += n;
        rem -= n;
        return true;
    }
    bool take_raw(size_t n, const uint8_t*& start) {
        if (n > rem) return false;
        start = ptr;
        ptr += n;
        rem -= n;
        return true;
    }
    bool read_compact_size(size_t& val) {
        const uint8_t* b = nullptr;
        if (!take_raw(1, b)) return false;
        if (b[0] < 253) {
            val = b[0];
            return true;
        }
        if (b[0] == 253) {
            const uint8_t* x = nullptr;
            if (!take_raw(2, x)) return false;
            uint16_t v = static_cast<uint16_t>(x[0]) | (static_cast<uint16_t>(x[1]) << 8);
            if (v < 253) return false;
            val = v;
            return true;
        }
        if (b[0] == 254) {
            const uint8_t* x = nullptr;
            if (!take_raw(4, x)) return false;
            uint32_t v = static_cast<uint32_t>(x[0]) | (static_cast<uint32_t>(x[1]) << 8) |
                         (static_cast<uint32_t>(x[2]) << 16) | (static_cast<uint32_t>(x[3]) << 24);
            if (v <= 65535 || v > kMaxBytes) return false;
            val = v;
            return true;
        }
        return false; // 0xff canonical values exceed kMaxBytes
    }
    bool read_chunks(size_t total_len, std::vector<uint8_t>& out) {
        out.clear();
        out.reserve(total_len);
        while (out.size() < total_len) {
            size_t n = std::min<size_t>(520, total_len - out.size());
            std::vector<uint8_t> want_prefix;
            if (n <= 75) {
                want_prefix.push_back(static_cast<uint8_t>(n));
            } else if (n <= 255) {
                want_prefix.push_back(0x4c);
                want_prefix.push_back(static_cast<uint8_t>(n));
            } else {
                want_prefix.push_back(0x4d);
                want_prefix.push_back(static_cast<uint8_t>(n & 0xff));
                want_prefix.push_back(static_cast<uint8_t>((n >> 8) & 0xff));
            }
            const uint8_t* got = nullptr;
            if (!take_raw(want_prefix.size(), got) ||
                std::memcmp(got, want_prefix.data(), want_prefix.size()) != 0) {
                return false;
            }
            const uint8_t* chunk = nullptr;
            if (!take_raw(n, chunk)) return false;
            out.insert(out.end(), chunk, chunk + n);
        }
        return true;
    }
};

std::vector<uint8_t> encode_script(const std::vector<uint8_t>& b) {
    std::vector<uint8_t> out;
    if (b.size() < 253) {
        out.push_back(static_cast<uint8_t>(b.size()));
    } else if (b.size() <= 65535) {
        out.push_back(253);
        out.push_back(static_cast<uint8_t>(b.size() & 0xff));
        out.push_back(static_cast<uint8_t>((b.size() >> 8) & 0xff));
    } else {
        out.push_back(254);
        uint32_t n = static_cast<uint32_t>(b.size());
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((n >> (8 * i)) & 0xff));
    }
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

void append_u32_le(std::vector<uint8_t>& dst, uint32_t v) {
    for (int i = 0; i < 4; ++i) dst.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

void append_u64_le(std::vector<uint8_t>& dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

struct TxIn {
    std::array<uint8_t, 36> point{};
    std::vector<uint8_t> script;
    std::array<uint8_t, 4> sequence{};
};

struct Prevout {
    int64_t koinu = 0;
    std::vector<uint8_t> spk;
};

int run_verify_sig() {
    std::string c_hex, d_hex, pk_hex, sig_hex;
    if (!std::getline(std::cin, c_hex) || !std::getline(std::cin, d_hex) ||
        !std::getline(std::cin, pk_hex) || !std::getline(std::cin, sig_hex)) {
        return 2;
    }
    std::vector<uint8_t> commitment, digest_v, pubkey, sig;
    if (!decode_hex(c_hex, commitment) || !decode_hex(d_hex, digest_v) ||
        !decode_hex(pk_hex, pubkey) || !decode_hex(sig_hex, sig) || digest_v.size() != 32) {
        return 2;
    }
    std::array<uint8_t, 32> digest{};
    std::memcpy(digest.data(), digest_v.data(), 32);
    return verify_draft_sig(commitment, digest, pubkey, sig);
}

int run_verify_input() {
    std::string line;
    if (!std::getline(std::cin, line)) return 2;
    int64_t idx_i64 = 0;
    try {
        idx_i64 = std::stoll(line);
    } catch (...) {
        return 2;
    }
    std::string raw_hex;
    if (!std::getline(std::cin, raw_hex)) return 2;
    std::vector<uint8_t> raw;
    if (!decode_hex(raw_hex, raw)) return 2;

    if (!std::getline(std::cin, line)) return 2;
    size_t prev_count = 0;
    try {
        int64_t pc = std::stoll(line);
        if (pc < 0) return 2;
        prev_count = static_cast<size_t>(pc);
    } catch (...) {
        return 2;
    }
    std::vector<Prevout> prev(prev_count);
    for (size_t i = 0; i < prev_count; ++i) {
        if (!std::getline(std::cin, line)) return 2;
        std::istringstream iss(line);
        std::string spk_hex;
        if (!(iss >> prev[i].koinu)) return 2;
        if (iss >> spk_hex) {
            if (!decode_hex(spk_hex, prev[i].spk)) return 2;
        }
    }

    if (raw.size() > kMaxBytes || idx_i64 < 0 || static_cast<size_t>(idx_i64) >= prev.size()) {
        return 1;
    }
    const size_t index = static_cast<size_t>(idx_i64);

    Cursor cur{raw.data(), raw.size()};
    const uint8_t* ver_ptr = nullptr;
    if (!cur.take_raw(4, ver_ptr)) return 1;
    size_t in_count = 0;
    if (!cur.read_compact_size(in_count) || in_count != prev.size() || in_count > cur.rem / 41) {
        return 1;
    }
    std::vector<TxIn> inputs(in_count);
    size_t spk_budget = kMaxBytes;
    for (size_t i = 0; i < in_count; ++i) {
        if (prev[i].koinu < 0 || prev[i].spk.size() > spk_budget) return 1;
        spk_budget -= prev[i].spk.size();
        const uint8_t* pt = nullptr;
        if (!cur.take_raw(36, pt)) return 1;
        std::memcpy(inputs[i].point.data(), pt, 36);
        size_t slen = 0;
        if (!cur.read_compact_size(slen) || !cur.take(slen, inputs[i].script)) return 1;
        const uint8_t* sq = nullptr;
        if (!cur.take_raw(4, sq)) return 1;
        std::memcpy(inputs[i].sequence.data(), sq, 4);
    }

    size_t out_count = 0;
    if (!cur.read_compact_size(out_count) || out_count < 1 || out_count > cur.rem / 9) {
        return 1;
    }
    const uint8_t* outputs_begin = cur.ptr;
    std::vector<std::vector<uint8_t>> outputs(out_count);
    for (size_t i = 0; i < out_count; ++i) {
        const uint8_t* out_start = cur.ptr;
        const uint8_t* val_ptr = nullptr;
        if (!cur.take_raw(8, val_ptr)) return 1;
        size_t slen = 0;
        const uint8_t* spk_ptr = nullptr;
        if (!cur.read_compact_size(slen) || !cur.take_raw(slen, spk_ptr)) return 1;
        outputs[i].assign(out_start, cur.ptr);
    }
    std::vector<uint8_t> outputs_all(outputs_begin, cur.ptr);
    const uint8_t* lock_ptr = nullptr;
    if (!cur.take_raw(4, lock_ptr) || cur.rem != 0) return 1;

    // Canonical Bare or P2SH template unwrap
    std::vector<uint8_t> code = prev[index].spk;
    std::vector<uint8_t> script = inputs[index].script;
    if (code.size() == 23 && code[0] == 0xa9 && code[1] == 20 && code[22] == 0x87) {
        bool found = false;
        for (size_t n : {size_t{41}, size_t{44}, size_t{45}}) {
            if (script.size() < n + 1) continue;
            size_t pos = script.size() - 1 - n;
            if (script[pos] != static_cast<uint8_t>(n)) continue;
            std::vector<uint8_t> redeem(script.begin() + static_cast<std::ptrdiff_t>(pos + 1), script.end());
            auto sha = sha256_bytes(redeem.data(), redeem.size());
            auto h160 = ripemd160_bytes(sha.data(), sha.size());
            if (CRYPTO_memcmp(h160.data(), code.data() + 2, 20) == 0) {
                code = std::move(redeem);
                script.resize(pos);
                found = true;
                break;
            }
        }
        if (!found) return 1;
    }

    if (code.size() < 35 || code[0] != 33 || code[34] != 0xb8) return 1;
    DraftAlg alg{};
    if (!lookup_alg(code[1], alg)) return 1;

    size_t items = 1 + (alg.pubkey_len + 519) / 520 + (alg.sig_len + 1 + 519) / 520;
    std::vector<uint8_t> want_tail(items / 2, 0x6d);
    if (items % 2 == 1) want_tail.push_back(0x75);
    want_tail.push_back(0x51);
    if (code.size() != 35 + want_tail.size() ||
        std::memcmp(code.data() + 35, want_tail.data(), want_tail.size()) != 0) {
        return 1;
    }

    Cursor sc{script.data(), script.size()};
    std::vector<uint8_t> sig_with_kind, pubkey;
    if (!sc.read_chunks(alg.sig_len + 1, sig_with_kind) ||
        !sc.read_chunks(alg.pubkey_len, pubkey) || sc.rem != 0) {
        return 1;
    }

    uint8_t kind = sig_with_kind[alg.sig_len];
    uint8_t mode = kind & 0x7f;
    bool anyone = (kind & 0x80) != 0;
    if (mode < 1 || mode > 3 || (mode == 3 && index >= outputs.size())) return 1;

    // Reconstruct DogecoinPQSighash
    auto tag = sha256_bytes(reinterpret_cast<const uint8_t*>(kSigHashTagStr), sizeof(kSigHashTagStr) - 1);
    std::vector<uint8_t> preimage;
    preimage.reserve(320);
    preimage.insert(preimage.end(), tag.begin(), tag.end());
    preimage.insert(preimage.end(), tag.begin(), tag.end());
    preimage.push_back(0x00);
    preimage.push_back(kind);
    preimage.insert(preimage.end(), ver_ptr, ver_ptr + 4);
    preimage.insert(preimage.end(), lock_ptr, lock_ptr + 4);

    if (!anyone) {
        std::vector<uint8_t> pts, amts, spks, seqs;
        for (size_t i = 0; i < inputs.size(); ++i) {
            pts.insert(pts.end(), inputs[i].point.begin(), inputs[i].point.end());
            append_u64_le(amts, static_cast<uint64_t>(prev[i].koinu));
            auto es = encode_script(prev[i].spk);
            spks.insert(spks.end(), es.begin(), es.end());
            seqs.insert(seqs.end(), inputs[i].sequence.begin(), inputs[i].sequence.end());
        }
        auto h_pts = sha256_bytes(pts.data(), pts.size());
        auto h_amts = sha256_bytes(amts.data(), amts.size());
        auto h_spks = sha256_bytes(spks.data(), spks.size());
        auto h_seqs = sha256_bytes(seqs.data(), seqs.size());
        preimage.insert(preimage.end(), h_pts.begin(), h_pts.end());
        preimage.insert(preimage.end(), h_amts.begin(), h_amts.end());
        preimage.insert(preimage.end(), h_spks.begin(), h_spks.end());
        preimage.insert(preimage.end(), h_seqs.begin(), h_seqs.end());
    }
    if (mode == 1) {
        auto h_outs = sha256_bytes(outputs_all.data(), outputs_all.size());
        preimage.insert(preimage.end(), h_outs.begin(), h_outs.end());
    }
    preimage.push_back(0x00);
    if (anyone) {
        preimage.insert(preimage.end(), inputs[index].point.begin(), inputs[index].point.end());
        append_u64_le(preimage, static_cast<uint64_t>(prev[index].koinu));
        auto es = encode_script(prev[index].spk);
        preimage.insert(preimage.end(), es.begin(), es.end());
        preimage.insert(preimage.end(), inputs[index].sequence.begin(), inputs[index].sequence.end());
    } else {
        append_u32_le(preimage, static_cast<uint32_t>(index));
    }
    if (mode == 3) {
        auto h_single = sha256_bytes(outputs[index].data(), outputs[index].size());
        preimage.insert(preimage.end(), h_single.begin(), h_single.end());
    }
    auto enc_code = encode_script(code);
    auto h_code = sha256_bytes(enc_code.data(), enc_code.size());
    preimage.insert(preimage.end(), h_code.begin(), h_code.end());

    auto digest = sha256_bytes(preimage.data(), preimage.size());
    std::vector<uint8_t> commitment(code.begin() + 1, code.begin() + 34);
    sig_with_kind.resize(alg.sig_len);
    return verify_draft_sig(commitment, digest, pubkey, sig_with_kind);
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    if (std::strcmp(argv[1], "--verify-sig") == 0) return run_verify_sig();
    if (std::strcmp(argv[1], "--verify-input") == 0) return run_verify_input();
    return 2;
}
