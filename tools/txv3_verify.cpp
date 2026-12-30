// Independent C++17 + OpenSSL 3.5+ verifier for DIP-PQ-0003 (Tx v3):
//   - Multi-input, multi-output stripped & extended Tx v3 wire decoding
//   - Single-pass cached aggregate PQSigHash across all 4 sighash modes (0x01/0x03/0x81/0x83)
//   - Full cryptographic verification of ML-DSA-44 (0x01), ML-DSA-65 (0x02),
//     SLH-DSA-SHA2-128s (0x03), and Hybrid secp256k1 low-S + ML-DSA-44 (0x11)
//
// Research/interop oracle only. Accepts public transaction and prevout fixtures
// on stdin; never accepts or stores private keys.

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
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

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "tools/txv3_verify.cpp requires OpenSSL 3.5 or newer for ML-DSA and SLH-DSA"
#endif

namespace {

using Bytes = std::vector<uint8_t>;
using Hash32 = std::array<uint8_t, 32>;

constexpr uint32_t kVersion3 = 3;
constexpr uint8_t kMarker = 0x00;
constexpr uint8_t kFlagPQWitness = 0x02;
constexpr uint8_t kWitnessEmpty = 0x00;
constexpr uint8_t kWitnessP2PQH = 0x01;
constexpr uint8_t kWitnessCoinbaseNonce = 0xfe;

constexpr uint8_t kAlgMLDSA44 = 0x01;
constexpr uint8_t kAlgMLDSA65 = 0x02;
constexpr uint8_t kAlgSLHDSA128s = 0x03;
constexpr uint8_t kAlgHybrid0x11 = 0x11;

constexpr uint8_t kSigHashAll = 0x01;
constexpr uint8_t kSigHashSingle = 0x03;
constexpr uint8_t kSigHashAllACP = 0x81;
constexpr uint8_t kSigHashSingleACP = 0x83;

constexpr size_t kMaxScriptLen = 10000;
constexpr size_t kMaxItems = 50000;
constexpr size_t kMaxHexLen = 2 * 1024 * 1024; // 1 MiB binary ceiling

struct AlgSpec {
    const char* ossl_name;
    size_t pub_bytes;
    size_t sig_bytes;
};

bool spec_of(uint8_t alg, AlgSpec& out) {
    switch (alg) {
        case kAlgMLDSA44:
            out = {"ML-DSA-44", 1312, 2420};
            return true;
        case kAlgMLDSA65:
            out = {"ML-DSA-65", 1952, 3309};
            return true;
        case kAlgSLHDSA128s:
            out = {"SLH-DSA-SHA2-128s", 32, 7856};
            return true;
        case kAlgHybrid0x11:
            out = {"ML-DSA-44", 33 + 1312, 64 + 2420};
            return true;
        default:
            return false;
    }
}

bool valid_sighash(uint8_t mode) {
    return mode == kSigHashAll || mode == kSigHashSingle ||
           mode == kSigHashAllACP || mode == kSigHashSingleACP;
}

bool hex_nibble(char c, uint8_t& out) {
    if (c >= '0' && c <= '9') {
        out = static_cast<uint8_t>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        out = static_cast<uint8_t>(10 + (c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        out = static_cast<uint8_t>(10 + (c - 'A'));
        return true;
    }
    return false;
}

bool decode_hex(const std::string& hex, Bytes& out) {
    if (hex.size() > kMaxHexLen || (hex.size() % 2) != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        uint8_t hi = 0, lo = 0;
        if (!hex_nibble(hex[i], hi) || !hex_nibble(hex[i + 1], lo)) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string encode_hex(const uint8_t* data, size_t n) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(kDigits[data[i] >> 4]);
        out.push_back(kDigits[data[i] & 0x0f]);
    }
    return out;
}

void append_u32_le(Bytes& dst, uint32_t v) {
    dst.push_back(static_cast<uint8_t>(v & 0xff));
    dst.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    dst.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
    dst.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
}

void append_u64_le(Bytes& dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}

void append_compact_size(Bytes& dst, uint64_t n) {
    if (n < 0xfd) {
        dst.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xffff) {
        dst.push_back(0xfd);
        dst.push_back(static_cast<uint8_t>(n & 0xff));
        dst.push_back(static_cast<uint8_t>((n >> 8) & 0xff));
    } else if (n <= 0xffffffffULL) {
        dst.push_back(0xfe);
        append_u32_le(dst, static_cast<uint32_t>(n));
    } else {
        dst.push_back(0xff);
        append_u64_le(dst, n);
    }
}

class Reader {
public:
    explicit Reader(const Bytes& data) : data_(data) {}

    size_t remaining() const { return data_.size() - pos_; }

    bool read_u8(uint8_t& out) {
        if (remaining() < 1) return false;
        out = data_[pos_++];
        return true;
    }

    bool read_u16_le(uint16_t& out) {
        if (remaining() < 2) return false;
        out = static_cast<uint16_t>(data_[pos_]) |
              (static_cast<uint16_t>(data_[pos_ + 1]) << 8);
        pos_ += 2;
        return true;
    }

    bool read_u32_le(uint32_t& out) {
        if (remaining() < 4) return false;
        out = static_cast<uint32_t>(data_[pos_]) |
              (static_cast<uint32_t>(data_[pos_ + 1]) << 8) |
              (static_cast<uint32_t>(data_[pos_ + 2]) << 16) |
              (static_cast<uint32_t>(data_[pos_ + 3]) << 24);
        pos_ += 4;
        return true;
    }

    bool read_u64_le(uint64_t& out) {
        if (remaining() < 8) return false;
        out = 0;
        for (int i = 0; i < 8; ++i) {
            out |= static_cast<uint64_t>(data_[pos_ + i]) << (8 * i);
        }
        pos_ += 8;
        return true;
    }

    bool read_bytes(uint8_t* dst, size_t n) {
        if (remaining() < n) return false;
        if (n > 0) std::memcpy(dst, data_.data() + pos_, n);
        pos_ += n;
        return true;
    }

    bool read_compact_size(uint64_t& out) {
        uint8_t prefix = 0;
        if (!read_u8(prefix)) return false;
        if (prefix < 0xfd) {
            out = prefix;
            return true;
        }
        if (prefix == 0xfd) {
            uint16_t v = 0;
            if (!read_u16_le(v) || v < 0xfd) return false; // non-minimal
            out = v;
            return true;
        }
        if (prefix == 0xfe) {
            uint32_t v = 0;
            if (!read_u32_le(v) || v <= 0xffff) return false; // non-minimal
            out = v;
            return true;
        }
        uint64_t v = 0;
        if (!read_u64_le(v) || v <= 0xffffffffULL) return false; // non-minimal
        out = v;
        return true;
    }

private:
    const Bytes& data_;
    size_t pos_ = 0;
};

Hash32 sha256_bytes(const uint8_t* data, size_t len) {
    Hash32 out{};
    SHA256(data, len, out.data());
    return out;
}

Hash32 double_sha256(const Bytes& data) {
    Hash32 first = sha256_bytes(data.data(), data.size());
    return sha256_bytes(first.data(), first.size());
}

struct TxIn {
    Hash32 prev_txid{};
    uint32_t prev_vout = 0;
    Bytes script_sig;
    uint32_t sequence = 0;

    bool is_coinbase() const {
        for (uint8_t b : prev_txid) {
            if (b != 0) return false;
        }
        return prev_vout == 0xffffffffU;
    }
};

struct TxOut {
    int64_t value = 0;
    Bytes script_pubkey;
};

struct PQWitnessEntry {
    uint8_t type = 0;
    uint8_t alg_id = 0;
    uint8_t sighash_type = 0;
    Bytes pubkey;
    Bytes signature;
    Hash32 nonce{};
};

struct TxV3 {
    uint32_t version = 0;
    std::vector<TxIn> inputs;
    std::vector<TxOut> outputs;
    std::vector<PQWitnessEntry> witnesses;
    uint32_t locktime = 0;

    bool is_coinbase() const {
        return inputs.size() == 1 && inputs[0].is_coinbase();
    }

    Bytes serialize_stripped() const {
        Bytes out;
        append_u32_le(out, version);
        append_compact_size(out, inputs.size());
        for (const auto& in : inputs) {
            out.insert(out.end(), in.prev_txid.begin(), in.prev_txid.end());
            append_u32_le(out, in.prev_vout);
            append_compact_size(out, in.script_sig.size());
            out.insert(out.end(), in.script_sig.begin(), in.script_sig.end());
            append_u32_le(out, in.sequence);
        }
        append_compact_size(out, outputs.size());
        for (const auto& o : outputs) {
            append_u64_le(out, static_cast<uint64_t>(o.value));
            append_compact_size(out, o.script_pubkey.size());
            out.insert(out.end(), o.script_pubkey.begin(), o.script_pubkey.end());
        }
        append_u32_le(out, locktime);
        return out;
    }
};

bool parse_tx_v3(const Bytes& raw, bool extended, TxV3& tx, std::string& err) {
    Reader r(raw);
    if (!r.read_u32_le(tx.version) || tx.version != kVersion3) {
        err = "invalid tx version";
        return false;
    }
    if (extended) {
        uint8_t marker = 0, flag = 0;
        if (!r.read_u8(marker) || !r.read_u8(flag) || marker != kMarker || flag != kFlagPQWitness) {
            err = "invalid v3 marker/flag";
            return false;
        }
    }

    uint64_t in_count = 0;
    if (!r.read_compact_size(in_count) || in_count == 0 || in_count > kMaxItems) {
        err = "invalid input count";
        return false;
    }
    tx.inputs.resize(static_cast<size_t>(in_count));
    for (auto& in : tx.inputs) {
        if (!r.read_bytes(in.prev_txid.data(), 32) || !r.read_u32_le(in.prev_vout)) {
            err = "truncated input outpoint";
            return false;
        }
        uint64_t slen = 0;
        if (!r.read_compact_size(slen) || slen > kMaxScriptLen || slen > r.remaining()) {
            err = "invalid scriptSig length";
            return false;
        }
        in.script_sig.resize(static_cast<size_t>(slen));
        if (!r.read_bytes(in.script_sig.data(), in.script_sig.size()) || !r.read_u32_le(in.sequence)) {
            err = "truncated input script/sequence";
            return false;
        }
    }

    uint64_t out_count = 0;
    if (!r.read_compact_size(out_count) || out_count == 0 || out_count > kMaxItems) {
        err = "invalid output count";
        return false;
    }
    tx.outputs.resize(static_cast<size_t>(out_count));
    for (auto& out : tx.outputs) {
        uint64_t val_u = 0;
        if (!r.read_u64_le(val_u) || val_u > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            err = "invalid or negative output value";
            return false;
        }
        out.value = static_cast<int64_t>(val_u);
        uint64_t slen = 0;
        if (!r.read_compact_size(slen) || slen > kMaxScriptLen || slen > r.remaining()) {
            err = "invalid output scriptPubKey length";
            return false;
        }
        out.script_pubkey.resize(static_cast<size_t>(slen));
        if (!r.read_bytes(out.script_pubkey.data(), out.script_pubkey.size())) {
            err = "truncated output scriptPubKey";
            return false;
        }
    }

    if (extended) {
        tx.witnesses.resize(tx.inputs.size());
        for (size_t i = 0; i < tx.inputs.size(); ++i) {
            auto& w = tx.witnesses[i];
            if (!r.read_u8(w.type)) {
                err = "truncated witness entry type";
                return false;
            }
            if (w.type == kWitnessEmpty) {
                if (tx.is_coinbase() && i == 0) {
                    err = "coinbase input 0 cannot use empty witness";
                    return false;
                }
            } else if (w.type == kWitnessCoinbaseNonce) {
                if (!(tx.is_coinbase() && i == 0)) {
                    err = "0xFE nonce only allowed on coinbase input 0";
                    return false;
                }
                if (!r.read_bytes(w.nonce.data(), 32)) {
                    err = "truncated coinbase witness nonce";
                    return false;
                }
            } else if (w.type == kWitnessP2PQH) {
                if (tx.is_coinbase() && i == 0) {
                    err = "coinbase input 0 cannot use P2PQH witness";
                    return false;
                }
                if (!tx.inputs[i].script_sig.empty()) {
                    err = "P2PQH input must have empty scriptSig";
                    return false;
                }
                if (!r.read_u8(w.alg_id) || !r.read_u8(w.sighash_type)) {
                    err = "truncated P2PQH witness header";
                    return false;
                }
                AlgSpec spec{};
                if (!spec_of(w.alg_id, spec) || !valid_sighash(w.sighash_type)) {
                    err = "unsupported algorithm or sighash in witness";
                    return false;
                }
                uint64_t pk_len = 0, sig_len = 0;
                if (!r.read_compact_size(pk_len) || pk_len != spec.pub_bytes || pk_len > r.remaining()) {
                    err = "invalid witness pubkey length";
                    return false;
                }
                w.pubkey.resize(static_cast<size_t>(pk_len));
                if (!r.read_bytes(w.pubkey.data(), w.pubkey.size())) {
                    err = "truncated witness pubkey";
                    return false;
                }
                if (!r.read_compact_size(sig_len) || sig_len != spec.sig_bytes || sig_len > r.remaining()) {
                    err = "invalid witness signature length";
                    return false;
                }
                w.signature.resize(static_cast<size_t>(sig_len));
                if (!r.read_bytes(w.signature.data(), w.signature.size())) {
                    err = "truncated witness signature";
                    return false;
                }
            } else {
                err = "reserved or unsupported witness entry type";
                return false;
            }
        }
    }

    if (!r.read_u32_le(tx.locktime)) {
        err = "truncated locktime";
        return false;
    }
    if (r.remaining() != 0) {
        err = "trailing bytes after transaction";
        return false;
    }
    return true;
}

struct PrecomputedHashes {
    Hash32 prevouts{};
    Hash32 amounts{};
    Hash32 script_pubkeys{};
    Hash32 sequences{};
    Hash32 outputs{};
};

bool precompute_hashes(const TxV3& tx, const std::vector<TxOut>& prevouts, PrecomputedHashes& pre) {
    if (prevouts.size() != tx.inputs.size()) return false;
    Bytes b_prev, b_amt, b_spk, b_seq, b_out;
    for (size_t i = 0; i < tx.inputs.size(); ++i) {
        if (prevouts[i].value < 0) return false;
        b_prev.insert(b_prev.end(), tx.inputs[i].prev_txid.begin(), tx.inputs[i].prev_txid.end());
        append_u32_le(b_prev, tx.inputs[i].prev_vout);

        append_u64_le(b_amt, static_cast<uint64_t>(prevouts[i].value));

        append_compact_size(b_spk, prevouts[i].script_pubkey.size());
        b_spk.insert(b_spk.end(), prevouts[i].script_pubkey.begin(), prevouts[i].script_pubkey.end());

        append_u32_le(b_seq, tx.inputs[i].sequence);
    }
    for (const auto& out : tx.outputs) {
        if (out.value < 0) return false;
        append_u64_le(b_out, static_cast<uint64_t>(out.value));
        append_compact_size(b_out, out.script_pubkey.size());
        b_out.insert(b_out.end(), out.script_pubkey.begin(), out.script_pubkey.end());
    }
    pre.prevouts = sha256_bytes(b_prev.data(), b_prev.size());
    pre.amounts = sha256_bytes(b_amt.data(), b_amt.size());
    pre.script_pubkeys = sha256_bytes(b_spk.data(), b_spk.size());
    pre.sequences = sha256_bytes(b_seq.data(), b_seq.size());
    pre.outputs = sha256_bytes(b_out.data(), b_out.size());
    return true;
}

bool compute_pq_sighash(const TxV3& tx, const std::vector<TxOut>& prevouts,
                        const PrecomputedHashes& pre, size_t input_idx,
                        uint8_t sighash_type, uint8_t alg_id, Hash32& out, std::string& err) {
    AlgSpec spec{};
    if (!valid_sighash(sighash_type) || !spec_of(alg_id, spec) ||
        input_idx >= tx.inputs.size() || prevouts.size() != tx.inputs.size()) {
        err = "invalid sighash parameters";
        return false;
    }

    const bool anyone_can_pay = (sighash_type & 0x80) != 0;
    const uint8_t base_type = sighash_type & 0x1f;
    Hash32 zero{};
    Hash32 h_prev = anyone_can_pay ? zero : pre.prevouts;
    Hash32 h_amt = anyone_can_pay ? zero : pre.amounts;
    Hash32 h_spk = anyone_can_pay ? zero : pre.script_pubkeys;
    Hash32 h_seq = anyone_can_pay ? zero : pre.sequences;
    Hash32 h_out = pre.outputs;

    if (base_type == kSigHashSingle) {
        h_seq = zero;
        if (input_idx >= tx.outputs.size()) {
            err = "SIGHASH_SINGLE input index has no matching output";
            return false;
        }
        Bytes single_out;
        append_u64_le(single_out, static_cast<uint64_t>(tx.outputs[input_idx].value));
        append_compact_size(single_out, tx.outputs[input_idx].script_pubkey.size());
        single_out.insert(single_out.end(),
                          tx.outputs[input_idx].script_pubkey.begin(),
                          tx.outputs[input_idx].script_pubkey.end());
        h_out = sha256_bytes(single_out.data(), single_out.size());
    }

    static const char kTag[] = "dogecoin-pq:sighash:v3";
    Hash32 tag_hash = sha256_bytes(reinterpret_cast<const uint8_t*>(kTag), sizeof(kTag) - 1);

    Bytes buf;
    buf.reserve(32 * 7 + 64);
    buf.insert(buf.end(), tag_hash.begin(), tag_hash.end());
    buf.insert(buf.end(), tag_hash.begin(), tag_hash.end());
    buf.push_back(0x00); // epoch
    buf.push_back(sighash_type);
    append_u32_le(buf, tx.version);
    append_u32_le(buf, tx.locktime);
    buf.insert(buf.end(), h_prev.begin(), h_prev.end());
    buf.insert(buf.end(), h_amt.begin(), h_amt.end());
    buf.insert(buf.end(), h_spk.begin(), h_spk.end());
    buf.insert(buf.end(), h_seq.begin(), h_seq.end());
    buf.insert(buf.end(), h_out.begin(), h_out.end());
    append_u32_le(buf, static_cast<uint32_t>(input_idx));
    buf.insert(buf.end(), tx.inputs[input_idx].prev_txid.begin(), tx.inputs[input_idx].prev_txid.end());
    append_u32_le(buf, tx.inputs[input_idx].prev_vout);
    append_u64_le(buf, static_cast<uint64_t>(prevouts[input_idx].value));
    buf.push_back(alg_id);

    out = sha256_bytes(buf.data(), buf.size());
    return true;
}

bool parse_p2pqh_spk(const Bytes& spk, uint8_t& alg_id, Hash32& pk_hash, bool& is_native_v0) {
    is_native_v0 = (spk.size() == 36 && spk[0] == 0x00 && spk[1] == 0x22 && spk[2] == 0x00);
    if (!is_native_v0) return false;
    alg_id = spk[3];
    AlgSpec spec{};
    if (!spec_of(alg_id, spec)) return false;
    std::memcpy(pk_hash.data(), spk.data() + 4, 32);
    return true;
}

Hash32 p2pqh_pubkey_hash(uint8_t alg_id, const Bytes& pubkey) {
    static const char kDomain[] = "dogecoin-pq:p2pqh:v1";
    Bytes buf;
    buf.reserve(sizeof(kDomain) + 1 + pubkey.size());
    buf.insert(buf.end(), reinterpret_cast<const uint8_t*>(kDomain),
               reinterpret_cast<const uint8_t*>(kDomain) + sizeof(kDomain)); // includes 0x00
    buf.push_back(alg_id);
    buf.insert(buf.end(), pubkey.begin(), pubkey.end());
    return sha256_bytes(buf.data(), buf.size());
}

bool verify_ossl_pq(const char* alg_name, const uint8_t* pub, size_t pub_len,
                    const uint8_t* msg, size_t msg_len,
                    const uint8_t* sig, size_t sig_len,
                    const std::string& ctx_str) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key_ex(nullptr, alg_name, nullptr, pub, pub_len),
        EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> mctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !mctx) return false;

    std::vector<unsigned char> ctx_buf(ctx_str.begin(), ctx_str.end());
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string("context-string", ctx_buf.data(), ctx_buf.size()),
        OSSL_PARAM_construct_end()
    };
    if (EVP_DigestVerifyInit_ex(mctx.get(), nullptr, nullptr, nullptr, nullptr, key.get(), params) != 1) {
        return false;
    }
    return EVP_DigestVerify(mctx.get(), sig, sig_len, msg, msg_len) == 1;
}

bool verify_secp256k1_low_s(const uint8_t* pub33, const uint8_t* sig64,
                            const Hash32& sighash, const std::string& ctx_str) {
    if (pub33[0] != 0x02 && pub33[0] != 0x03) return false;
    if (ctx_str.size() > 255) return false;

    // 1. Strict RFC 6979 / BIP-62 low-S bounds: 1 <= r < N and 1 <= s <= N/2.
    static const char* kOrderHex = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
    static const char* kHalfOrderHex = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0";

    BIGNUM* n_raw = nullptr;
    BIGNUM* half_raw = nullptr;
    if (BN_hex2bn(&n_raw, kOrderHex) == 0 || BN_hex2bn(&half_raw, kHalfOrderHex) == 0) {
        BN_free(n_raw);
        BN_free(half_raw);
        return false;
    }
    std::unique_ptr<BIGNUM, decltype(&BN_free)> order(n_raw, BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> half_order(half_raw, BN_free);

    BIGNUM* r_raw = BN_bin2bn(sig64, 32, nullptr);
    BIGNUM* s_raw = BN_bin2bn(sig64 + 32, 32, nullptr);
    if (!r_raw || !s_raw) {
        BN_free(r_raw);
        BN_free(s_raw);
        return false;
    }
    if (BN_is_zero(r_raw) || BN_cmp(r_raw, order.get()) >= 0 ||
        BN_is_zero(s_raw) || BN_cmp(s_raw, half_order.get()) > 0) {
        BN_free(r_raw);
        BN_free(s_raw);
        return false;
    }

    // 2. Encode (r, s) as DER ECDSA_SIG for EVP_PKEY_verify.
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> esig(ECDSA_SIG_new(), ECDSA_SIG_free);
    if (!esig || ECDSA_SIG_set0(esig.get(), r_raw, s_raw) != 1) {
        BN_free(r_raw);
        BN_free(s_raw);
        return false;
    }
    int der_len = i2d_ECDSA_SIG(esig.get(), nullptr);
    if (der_len <= 0) return false;
    Bytes der(static_cast<size_t>(der_len));
    unsigned char* der_ptr = der.data();
    if (i2d_ECDSA_SIG(esig.get(), &der_ptr) != der_len) return false;

    // 3. Hybrid ECDSA domain-separated prehash:
    //    SHA256("dogecoin-pq:hybrid-ecdsa:v1" || 0x00 || uint8(len(ctx)) || ctx || sighash[32])
    static const char kHybridDomain[] = "dogecoin-pq:hybrid-ecdsa:v1";
    Bytes pre;
    pre.reserve(sizeof(kHybridDomain) + 1 + ctx_str.size() + 32);
    pre.insert(pre.end(), reinterpret_cast<const uint8_t*>(kHybridDomain),
               reinterpret_cast<const uint8_t*>(kHybridDomain) + sizeof(kHybridDomain)); // includes 0x00
    pre.push_back(static_cast<uint8_t>(ctx_str.size()));
    pre.insert(pre.end(), ctx_str.begin(), ctx_str.end());
    pre.insert(pre.end(), sighash.begin(), sighash.end());
    Hash32 ec_digest = sha256_bytes(pre.data(), pre.size());

    // 4. Construct secp256k1 EVP_PKEY via OSSL_PARAM_BLD and validate public point.
    std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "secp256k1", 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub33, 33) != 1) {
        return false;
    }
    std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(OSSL_PARAM_BLD_to_param(bld.get()), OSSL_PARAM_free);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> kctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* pkey_raw = nullptr;
    if (!params || !kctx || EVP_PKEY_fromdata_init(kctx.get()) != 1 ||
        EVP_PKEY_fromdata(kctx.get(), &pkey_raw, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        return false;
    }
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(pkey_raw, EVP_PKEY_free);

    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> chk(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr), EVP_PKEY_CTX_free);
    if (!chk || EVP_PKEY_public_check(chk.get()) != 1) return false;

    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> vctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr), EVP_PKEY_CTX_free);
    if (!vctx || EVP_PKEY_verify_init(vctx.get()) != 1) return false;
    return EVP_PKEY_verify(vctx.get(), der.data(), der.size(), ec_digest.data(), ec_digest.size()) == 1;
}

bool read_stdin_fixture(Bytes& tx_raw, std::vector<TxOut>& prevouts, std::string& err) {
    std::string tx_hex;
    if (!(std::cin >> tx_hex) || !decode_hex(tx_hex, tx_raw)) {
        err = "invalid transaction hex on stdin";
        return false;
    }
    size_t count = 0;
    if (!(std::cin >> count) || count == 0 || count > kMaxItems) {
        err = "invalid prevout count on stdin";
        return false;
    }
    prevouts.resize(count);
    for (size_t i = 0; i < count; ++i) {
        int64_t val = 0;
        std::string spk_hex;
        if (!(std::cin >> val >> spk_hex) || val < 0) {
            err = "invalid prevout value on stdin";
            return false;
        }
        prevouts[i].value = val;
        if (spk_hex != "-") {
            if (!decode_hex(spk_hex, prevouts[i].script_pubkey) || prevouts[i].script_pubkey.size() > kMaxScriptLen) {
                err = "invalid prevout scriptPubKey hex on stdin";
                return false;
            }
        }
    }
    return true;
}

bool network_context(const std::string& net, std::string& ctx_out) {
    if (net == "dq") {
        ctx_out = "dogecoin-pq:tx:v3:mainnet";
        return true;
    }
    if (net == "tdq") {
        ctx_out = "dogecoin-pq:tx:v3:testnet";
        return true;
    }
    if (net == "rdq") {
        ctx_out = "dogecoin-pq:tx:v3:regtest";
        return true;
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: txv3_verify sighash <idx> <sighash_hex> <alg_hex> | verify <dq|tdq|rdq>\n";
        return 2;
    }
    const std::string cmd = argv[1];
    Bytes tx_raw;
    std::vector<TxOut> prevouts;
    std::string err;
    if (!read_stdin_fixture(tx_raw, prevouts, err)) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }

    if (cmd == "sighash") {
        if (argc != 5) {
            std::cerr << "error: sighash requires <idx> <sighash_hex> <alg_hex>\n";
            return 2;
        }
        TxV3 tx;
        if (!parse_tx_v3(tx_raw, false, tx, err)) {
            std::cerr << "error: " << err << "\n";
            return 1;
        }
        PrecomputedHashes pre;
        if (!precompute_hashes(tx, prevouts, pre)) {
            std::cerr << "error: precompute_hashes failed\n";
            return 1;
        }
        size_t idx = std::stoul(argv[2]);
        uint8_t sh = static_cast<uint8_t>(std::stoul(argv[3], nullptr, 16));
        uint8_t alg = static_cast<uint8_t>(std::stoul(argv[4], nullptr, 16));
        Hash32 digest{};
        if (!compute_pq_sighash(tx, prevouts, pre, idx, sh, alg, digest, err)) {
            std::cerr << "error: " << err << "\n";
            return 1;
        }
        std::cout << encode_hex(digest.data(), digest.size()) << "\n";
        return 0;
    }

    if (cmd == "verify") {
        if (argc != 3) {
            std::cerr << "error: verify requires <dq|tdq|rdq>\n";
            return 2;
        }
        std::string ctx_str;
        if (!network_context(argv[2], ctx_str)) {
            std::cerr << "error: unsupported network\n";
            return 1;
        }
        TxV3 tx;
        if (!parse_tx_v3(tx_raw, true, tx, err)) {
            std::cerr << "error: " << err << "\n";
            return 1;
        }
        if (tx.is_coinbase()) {
            std::cerr << "error: coinbase transaction cannot be P2PQH-verified\n";
            return 1;
        }
        PrecomputedHashes pre;
        if (!precompute_hashes(tx, prevouts, pre)) {
            std::cerr << "error: precompute_hashes failed\n";
            return 1;
        }
        for (size_t i = 0; i < tx.inputs.size(); ++i) {
            uint8_t spk_alg = 0;
            Hash32 expected_pk_hash{};
            bool is_native_v0 = false;
            const bool is_p2pqh = parse_p2pqh_spk(prevouts[i].script_pubkey, spk_alg, expected_pk_hash, is_native_v0);
            if (!is_p2pqh && is_native_v0) {
                std::cerr << "error: unsupported/reserved algorithm in native v0 prevout " << i << "\n";
                return 1;
            }
            const auto& w = tx.witnesses[i];
            if (!is_p2pqh) {
                if (w.type != kWitnessEmpty) {
                    std::cerr << "error: non-P2PQH input " << i << " must carry 0x00 empty witness\n";
                    return 1;
                }
                continue;
            }
            if (!tx.inputs[i].script_sig.empty() || w.type != kWitnessP2PQH || w.alg_id != spk_alg) {
                std::cerr << "error: input " << i << " witness/scriptPubKey mismatch\n";
                return 1;
            }
            Hash32 got_hash = p2pqh_pubkey_hash(w.alg_id, w.pubkey);
            if (CRYPTO_memcmp(got_hash.data(), expected_pk_hash.data(), 32) != 0) {
                std::cerr << "error: input " << i << " pubkey commitment mismatch\n";
                return 1;
            }
            Hash32 sighash{};
            if (!compute_pq_sighash(tx, prevouts, pre, i, w.sighash_type, w.alg_id, sighash, err)) {
                std::cerr << "error: input " << i << " sighash: " << err << "\n";
                return 1;
            }
            AlgSpec spec{};
            spec_of(w.alg_id, spec);
            if (w.alg_id == kAlgHybrid0x11) {
                // Logical AND: BOTH secp256k1 low-S ECDSA and ML-DSA-44 MUST verify.
                const bool ec_ok = verify_secp256k1_low_s(w.pubkey.data(), w.signature.data(), sighash, ctx_str);
                const bool pq_ok = verify_ossl_pq(spec.ossl_name, w.pubkey.data() + 33, 1312,
                                                  sighash.data(), 32,
                                                  w.signature.data() + 64, 2420, ctx_str);
                if (!ec_ok || !pq_ok) {
                    std::cerr << "error: input " << i << " hybrid 0x11 verification failed (ec="
                              << ec_ok << ", pq=" << pq_ok << ")\n";
                    return 1;
                }
            } else {
                if (!verify_ossl_pq(spec.ossl_name, w.pubkey.data(), w.pubkey.size(),
                                    sighash.data(), 32,
                                    w.signature.data(), w.signature.size(), ctx_str)) {
                    std::cerr << "error: input " << i << " PQ signature verification failed\n";
                    return 1;
                }
            }
        }

        const Bytes stripped = tx.serialize_stripped();
        const Hash32 txid = double_sha256(stripped);
        const Hash32 wtxid = double_sha256(tx_raw);
        std::cout << "OK " << encode_hex(txid.data(), 32) << " " << encode_hex(wtxid.data(), 32) << "\n";
        return 0;
    }

    std::cerr << "error: unknown subcommand\n";
    return 2;
}
