// Opt-in Regtest HD discovery, planning and signing. No implicit relay.
#ifndef DOGECOIN_PQ_SELECTION_H
#define DOGECOIN_PQ_SELECTION_H

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace pqregtest {

static void PlanCheck(bool ok, const char* reason)
{
    if (!ok) throw JSONRPCError(RPC_INVALID_PARAMETER, reason);
}

struct HDPosition
{
    uint32_t branch, index;
};

struct OwnedCoin
{
    COutPoint point;
    CTxOut prev;
    HDPosition path;
};

// Pin the first indexed account. Rotate the remaining banks on overflow. Each key
// reveals neither the account number nor a per-address lookup token.
class IndexDB : public InputDB
{
    const std::string legacy{"pqhdindex1"};
    static std::pair<std::string, uint32_t> Key(uint32_t shard)
    {
        return std::make_pair(std::string("pqhdshard1"), shard);
    }
    const std::string cursor{"pqhdnext1"};
    uint32_t target = 0;
    bool rotate = false;

    static std::pair<std::string, uint32_t> CheckpointKey(uint32_t slot)
    {
        return std::make_pair(std::string("pqscan1"), slot);
    }

    // Bank zero retains the previous key and encryption slot assignments.
    // Look up accounts inside authenticated pages, never through public keys.
    uint32_t Banks()
    {
        uint32_t count = 0;
        for (uint32_t i = 0; i < INDEX_BANKS*INDEX_SHARDS; ++i) {
            if (!Present(Key(i))) continue;
            WalletCheck(count == i);
            ++count;
        }
        WalletCheck(count % INDEX_SHARDS == 0 && !(count && Present(legacy)));
        WalletCheck(!Present(cursor) || count == INDEX_BANKS*INDEX_SHARDS);
        return count / INDEX_SHARDS;
    }

    CKeyingMaterial Page(uint32_t i)
    {
        SealedSlot sealed{SHARD_BYTES+28, {}};
        CKeyingMaterial page;
        WalletCheck(Read(Key(i), sealed) &&
                    pwalletMain->CryptRegtestSlot(false, PageSlot(i), page, sealed.record));
        ++reads;
        return page;
    }

public:
    uint32_t reads = 0;

    bool LoadPage(uint32_t account, uint32_t shard, CKeyingMaterial& page)
    {
        WalletCheck(shard < INDEX_SHARDS);
        const uint32_t banks = Banks();
        for (uint32_t bank = 0; bank < banks; ++bank) {
            page = Page(bank*INDEX_SHARDS+shard);
            if (ReadBE32(page.data()) == account) return true;
        }
        return false;
    }

    bool Load(uint32_t account, CKeyingMaterial& plain, bool& migrate)
    {
        const uint32_t banks = Banks();
        migrate = Present(legacy);
        if (migrate) {
            SealedSlot sealed{INDEX_BYTES+28, {}};
            WalletCheck(Read(legacy, sealed) &&
                        pwalletMain->CryptRegtestSlot(false, HD_INDEX, plain, sealed.record));
            return ReadBE32(plain.data()) == account;
        }
        rotate = banks == INDEX_BANKS;
        uint32_t bankToWrite = banks;
        if (rotate) {
            bankToWrite = 1;
            if (Present(cursor)) WalletCheck(Read(cursor, bankToWrite));
            WalletCheck(bankToWrite > 0 && bankToWrite < INDEX_BANKS);
        }
        target = bankToWrite*INDEX_SHARDS;
        for (uint32_t bank = 0; bank < banks; ++bank) {
            plain.resize(INDEX_BYTES);
            for (uint32_t i = 0; i < INDEX_SHARDS; ++i) {
                const auto page = Page(bank*INDEX_SHARDS+i);
                if (!i) std::copy_n(page.begin(), 4, plain.begin());
                WalletCheck(ReadBE32(page.data()) == ReadBE32(plain.data()));
                std::copy(page.begin()+4, page.end(), plain.begin()+4+i*SHARD_PATHS*32);
            }
            if (ReadBE32(plain.data()) == account) return true;
        }
        return false;
    }

    void Save(uint32_t slot, CKeyingMaterial& data)
    {
        SealedSlot sealed{CHECKPOINT_BYTES+28, {}};
        WalletCheck(slot < CHECKPOINT_TOTAL && data.size() == CHECKPOINT_BYTES &&
                    pwalletMain->CryptRegtestSlot(true, CheckpointSlotID(slot), data, sealed.record));
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Write(CheckpointKey(slot), sealed) && TxnCommit());
        IncrementUpdateCounter();
    }

    CKeyingMaterial Restore(uint32_t slot)
    {
        SealedSlot sealed{CHECKPOINT_BYTES+28, {}};
        CKeyingMaterial data;
        WalletCheck(slot < CHECKPOINT_TOTAL && Read(CheckpointKey(slot), sealed) &&
                    pwalletMain->CryptRegtestSlot(false, CheckpointSlotID(slot), data, sealed.record));
        return data;
    }

    void Discard(uint32_t slot)
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && slot < CHECKPOINT_TOTAL && Erase(CheckpointKey(slot)) && TxnCommit());
        IncrementUpdateCounter();
    }

    void Store(const CKeyingMaterial& plain)
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && plain.size() == INDEX_BYTES);
        for (uint32_t i = 0; i < INDEX_SHARDS; ++i) {
            CKeyingMaterial page(SHARD_BYTES);
            std::copy_n(plain.begin(), 4, page.begin());
            std::copy_n(plain.begin()+4+i*SHARD_PATHS*32, SHARD_PATHS*32, page.begin()+4);
            SealedSlot sealed{SHARD_BYTES+28, {}};
            WalletCheck(pwalletMain->CryptRegtestSlot(true, PageSlot(target+i), page, sealed.record) &&
                        Write(Key(target+i), sealed));
        }
        if (rotate) {
            const uint32_t next = 1 + (target/INDEX_SHARDS) % (INDEX_BANKS-1);
            WalletCheck(Write(cursor, next));
        }
        if (Present(legacy)) WalletCheck(Erase(legacy));
        WalletCheck(TxnCommit());
        IncrementUpdateCounter();
    }

    void Clear()
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn != nullptr);
        if (Present(cursor)) WalletCheck(Erase(cursor));
        for (uint32_t slot = 0; slot < CHECKPOINT_TOTAL; ++slot)
            if (Present(CheckpointKey(slot))) WalletCheck(Erase(CheckpointKey(slot)));
        for (uint32_t i = 0; i < INDEX_SHARDS*INDEX_BANKS; ++i)
            if (Present(Key(i))) WalletCheck(Erase(Key(i)));
        if (Present(legacy)) WalletCheck(Erase(legacy));
        WalletCheck(TxnCommit());
        IncrementUpdateCounter();
    }
};

// Matching transactions live only in RAM. An explicitly saved checkpoint
// keeps encrypted block sizes and match flags. Wipe the address map on free.
struct HDHistory
{
    struct Block
    {
        uint256 hash;
        uint64_t cumulativeBytes;
        std::vector<CTransactionRef> matches;
    };
    uint32_t account;
    using Entry = std::pair<const uint256, HDPosition>;
    using Bucket = std::map<uint256, HDPosition, std::less<uint256>, secure_allocator<Entry>>;
    std::array<Bucket, INDEX_SHARDS> buckets;
    Bucket& BucketFor(const uint256& id) { return buckets[id.begin()[0] % INDEX_SHARDS]; }
    bool Contains(const uint256& id) { return BucketFor(id).count(id); }
    std::vector<Block> blocks;
};

// Core 1.14 has one wallet. Its timer can signal Lock() without holding
// cs_wallet. Never take a wallet or chain lock from this callback.
static std::shared_ptr<HDHistory>& HistoryCache()
{
    // Its secure_allocator must release all nodes before Core destroys
    // the backing pool during process teardown.
    (void)LockedPoolManager::Instance();
    static std::shared_ptr<HDHistory> cached;
    return cached;
}

static void ForgetScan();

static void DropHistory()
{
    ForgetScan();
    std::atomic_store(&HistoryCache(), std::shared_ptr<HDHistory>());
}

static void WatchLock()
{
    static const auto connection = pwalletMain->NotifyStatusChanged.connect(
        [](CCryptoKeyStore* wallet) { if (wallet->IsLocked()) DropHistory(); });
    (void)connection;
}

static UniValue ClearIndex(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 0, "cleardualindex");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    DropHistory();
    IndexDB().Clear();
    return UniValue(true);
}

struct AccountView
{
    std::shared_ptr<HDHistory> history;
    unsigned int blocksRead = 0;
    size_t matched = 0;
    bool details;
    const std::atomic<bool>* cancel;
    void CheckRunning() const { WalletCheck(!cancel || !cancel->load()); }
    std::string source = "memory";
    std::set<std::pair<uint32_t, uint32_t>> seen;
    std::vector<OwnedCoin> coins;
    CAmount confirmed = 0, available = 0;
    uint256 tip;
    UniValue rows{UniValue::VARR};

    unsigned int pagesRead = 0;
    uint256 first;

    explicit AccountView(uint32_t account, bool verbose = true, const std::atomic<bool>* stop = nullptr,
                         uint32_t shard = INDEX_SHARDS)
        : details(verbose), cancel(stop)
    {
        // A scoped view is never installed in the account cache or used
        // for planning. Background workers own independent block histories.
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        CheckRunning();
        const CKeyingMaterial profile = LoadProfile();
        WatchLock();
        const bool scoped = shard < INDEX_SHARDS;
        const uint32_t begin = scoped ? shard*SHARD_PATHS : 0;
        const uint32_t length = scoped ? SHARD_PATHS : INDEX_SHARDS*SHARD_PATHS;
        first = RecipientID(DualKey(profile, account, begin/2048, begin%2048).Script());
        if (!scoped && !stop) {
            history = std::atomic_load(&HistoryCache());
            if (history && history->account == account && history->Contains(first)) return;
        }

        history = std::make_shared<HDHistory>();
        history->account = account;
        IndexDB db;
        CKeyingMaterial plain;
        bool migrate = false;
        const bool loaded = scoped ? db.LoadPage(account, shard, plain) : db.Load(account, plain, migrate);
        pagesRead = db.reads;
        source = loaded ? "wallet" : "derived";
        if (!loaded) {
            plain.resize(4+length*32);
            WriteBE32(plain.data(), account);
        }
        for (uint32_t i = 0; i < length; ++i) {
            if (i % 32 == 0) CheckRunning();
            const uint32_t n = begin+i;
            const HDPosition path{n / 2048, n % 2048};
            unsigned char* bytes = plain.data()+4+32*i;
            uint256 id;
            if (loaded) {
                std::copy(bytes, bytes+32, id.begin());
            } else {
                id = RecipientID(DualKey(profile, account, path.branch, path.index).Script());
                std::copy(id.begin(), id.end(), bytes);
            }
            WalletCheck((i || id == first) && history->BucketFor(id).emplace(id, path).second);
        }
        RequireCustody();
        CheckRunning();
        if (!scoped && !stop) {
            if (!loaded || migrate) db.Store(plain);
            std::atomic_store(&HistoryCache(), history);
        }
    }

    void Observe(const CTransaction& tx, bool inPool, InputDB& reservations)
    {
        CCoins chain, live;
        bool loaded = false;
        for (unsigned int n = 0; n < tx.vout.size(); ++n) {
            if (n % 64 == 0) CheckRunning();
            const CTxOut& prev = tx.vout[n];
            if (prev.scriptPubKey.size() != 68) continue;
            const auto id = RecipientID(prev.scriptPubKey);
            const auto& scripts = history->BucketFor(id);
            const auto it = scripts.find(id);
            if (it == scripts.end()) continue;
            const HDPosition path = it->second;
            // Even a spent or pending output makes this change path unsuitable.
            seen.emplace(path.branch, path.index);
            if (inPool || tx.IsCoinBase()) continue;
            if (!loaded) {
                pcoinsTip->GetCoins(tx.GetHash(), chain);
                live = chain;
                mempool.pruneSpent(tx.GetHash(), live);
                loaded = true;
            }
            if (!chain.IsAvailable(n)) continue;
            ++matched;
            WalletCheck(chain.vout[n] == prev && matched <= MAX_HD_COINS &&
                        MoneyRange(prev.nValue) && prev.nValue <= MAX_MONEY-confirmed);
            const bool locked = pwalletMain->IsLockedCoin(tx.GetHash(), n);
            const bool pending = !live.IsAvailable(n);
            confirmed += prev.nValue;
            uint256 owner;
            const bool reserved = reservations.Held(COutPoint(tx.GetHash(), n), owner);
            if (!locked && !pending && !reserved) {
                available += prev.nValue;
                coins.push_back({COutPoint(tx.GetHash(), n), prev, path});
            }
            if (!details) continue;
            UniValue row(UniValue::VOBJ);
            row.pushKV("txid", tx.GetHash().GetHex());
            row.pushKV("vout", int64_t(n));
            row.pushKV("branch", int64_t(path.branch));
            row.pushKV("index", int64_t(path.index));
            row.pushKV("value_koinu", prev.nValue);
            row.pushKV("locked", locked);
            row.pushKV("reserved", reserved);
            if (reserved) row.pushKV("reservation_id", HexStr(owner));
            row.pushKV("pending_spend", pending);
            rows.push_back(row);
        }
    }

    void Rewind()
    {
        AssertLockHeld(cs_main);
        WalletCheck(chainActive.Tip() && chainActive.Height() <= 4096);
        // Entry i represents height i+1. Roll back to the common ancestor
        // even for equal-height forks. Publish only complete block entries.
        auto& blocks = history->blocks;
        while (!blocks.empty() && (blocks.size() > size_t(chainActive.Height()) ||
               blocks.back().hash != chainActive[blocks.size()]->GetBlockHash()))
            blocks.pop_back();
    }

    void Append(const CDiskBlockPos& pos, const uint256& hash)
    {
        CheckRunning();
        auto& blocks = history->blocks;
        uint64_t used = blocks.empty() ? 0 : blocks.back().cumulativeBytes;
        CBlock block;
        WalletCheck(!pos.IsNull() && ReadBlockFromDisk(block, pos, Params().GetConsensus(blocks.size()+1)) &&
                    block.GetHash() == hash);
        used += ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
        WalletCheck(used <= 64 * 1024 * 1024);
        HDHistory::Block entry{hash, used, {}};
        for (const auto& tx : block.vtx) {
            CheckRunning();
            for (const auto& out : tx->vout) {
                if (out.scriptPubKey.size() == 68 && history->Contains(RecipientID(out.scriptPubKey))) {
                    entry.matches.push_back(tx);
                    break;
                }
            }
        }
        blocks.push_back(std::move(entry));
        ++blocksRead;
    }

    // Only the worker's paused prefix is saved. Bind the path scope to
    // the current HD root and the whole prefix to its terminal block hash.
    CKeyingMaterial Checkpoint(uint32_t shard, uint32_t slice) const
    {
        const auto& blocks = history->blocks;
        WalletCheck(!blocks.empty() && blocks.size() <= 4096);
        CKeyingMaterial data(CHECKPOINT_BYTES, 0);
        WriteBE32(data.data(), history->account);
        WriteBE32(data.data()+4, shard);
        WriteBE32(data.data()+8, slice);
        WriteBE32(data.data()+12, blocks.size());
        std::copy(first.begin(), first.end(), data.begin()+16);
        std::copy(blocks.back().hash.begin(), blocks.back().hash.end(), data.begin()+48);
        uint64_t previous = 0;
        for (size_t i = 0; i < blocks.size(); ++i) {
            const auto& entry = blocks[i];
            const uint32_t bytes = entry.cumulativeBytes-previous;
            WriteBE32(data.data()+80+4*i, bytes | (entry.matches.empty() ? 0U : 0x80000000U));
            previous = entry.cumulativeBytes;
        }
        return data;
    }

    uint32_t Recover(const CKeyingMaterial& data)
    {
        WalletCheck(data.size() == CHECKPOINT_BYTES &&
                    CRYPTO_memcmp(first.begin(), data.data()+16, 32) == 0);
        const uint32_t height = ReadBE32(data.data()+12);
        WalletCheck(height && height <= 4096);
        std::vector<std::pair<CDiskBlockPos, uint256>> prefix;
        {
            LOCK(cs_main);
            WalletCheck(chainActive.Tip() && chainActive.Height() <= 4096);
            // A shorter or different branch cannot inherit negative matches.
            if (!chainActive[height] || CRYPTO_memcmp(chainActive[height]->GetBlockHash().begin(),
                                                     data.data()+48, 32) != 0) return 0;
            for (uint32_t h = 1; h <= height; ++h)
                prefix.emplace_back(chainActive[h]->GetBlockPos(), chainActive[h]->GetBlockHash());
        }
        uint64_t used = 0;
        for (uint32_t i = 0; i < height; ++i) {
            CheckRunning();
            const uint32_t value = ReadBE32(data.data()+80+4*i);
            const uint32_t bytes = value & 0x7fffffffU;
            used += bytes;
            WalletCheck(bytes && used <= 64*1024*1024);
            if (value & 0x80000000U) {
                Append(prefix[i].first, prefix[i].second);
                const auto& entry = history->blocks.back();
                WalletCheck(entry.cumulativeBytes == used && !entry.matches.empty());
            } else {
                history->blocks.push_back({prefix[i].second, used, {}});
            }
        }
        // Scan rewinds again under cs_main before using any restored match.
        return height;
    }

    void Scan()
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(pwalletMain->cs_wallet);
        AssertLockHeld(mempool.cs);
        RequireCustody();
        CheckRunning();
        Rewind();
        WalletCheck(mempool.size() <= 4096);
        tip = chainActive.Tip()->GetBlockHash();
        auto& blocks = history->blocks;
        for (int h = int(blocks.size())+1; h <= chainActive.Height(); ++h)
            Append(chainActive[h]->GetBlockPos(), chainActive[h]->GetBlockHash());
        uint64_t used = blocks.empty() ? 0 : blocks.back().cumulativeBytes;
        // Never cache availability, wallet locks, reservations or the mempool.
        InputDB reservations;
        for (const auto& block : blocks)
            for (const auto& tx : block.matches) Observe(*tx, false, reservations);
        std::vector<uint256> pending;
        mempool.queryHashes(pending);
        for (const auto& id : pending) {
            const CTransactionRef tx = mempool.get(id);
            WalletCheck(bool(tx));
            used += ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            Observe(*tx, true, reservations);
        }
        RequireCustody();
    }
};

static UniValue DiscoverDualHD(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "discoverdualhd account");
    const uint32_t account = PathNumber(request.params[0]);
    AccountView view(account);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    view.Scan();
    UniValue result(UniValue::VOBJ), paths(UniValue::VARR);
    for (const auto& position : view.seen) {
        UniValue path(UniValue::VARR);
        path.push_back(int64_t(position.first));
        path.push_back(int64_t(position.second));
        paths.push_back(path);
    }
    result.pushKV("account", int64_t(account));
    result.pushKV("bestblock", view.tip.GetHex());
    result.pushKV("index_source", view.source);
    result.pushKV("blocks_read", int64_t(view.blocksRead));
    result.pushKV("seen_paths", paths);
    result.pushKV("confirmed_koinu", view.confirmed);
    result.pushKV("available_koinu", view.available);
    result.pushKV("outputs", view.rows);
    return result;
}

// At most four independent account workers. Wallet derivation and the final
// live UTXO check stay locked. Disk reads and matching run concurrently.
// Never acquire a wallet or chain lock while holding the job mutex.
class DiscoveryWorker
{
    struct Job
    {
        const uint256 id = GetRandHash();
        const uint32_t account, shard, slice;
        const uint32_t autoSlot;
        Job(uint32_t a, uint32_t s, uint32_t limit, uint32_t slot)
            : account(a), shard(s), slice(limit), autoSlot(slot) {}
        bool Automatic() const { return autoSlot < CHECKPOINT_TOTAL; }
        unsigned int writes = 0;
        std::atomic<bool> cancel{false};
        CKeyingMaterial saved;
        uint32_t restored = 0;
        bool fromDisk = false;
        std::string state{"running"};
        UniValue rows{UniValue::VARR};
        uint256 tip;
        CAmount confirmed = 0, available = 0;
        unsigned int height = 0, reads = 0, pages = 0;
        std::string source;
    };

    std::mutex mutex;
    std::condition_variable wake;
    std::map<uint256, std::shared_ptr<Job>> jobs;
    std::vector<std::thread> workers;
    unsigned int busy = 0;
    bool closing = false;

    // Serialize writes with cancellation, index clearing and wallet lock.
    // A failed write terminates the job before it can publish a result.
    void Persist(AccountView& view, Job& job)
    {
        auto snapshot = view.Checkpoint(job.shard, job.slice);
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        RequireCustody();
        view.CheckRunning();
        IndexDB().Save(job.autoSlot, snapshot);
        ++job.writes;
    }

    void Scan(AccountView& view, Job& job)
    {
        for (;;) {
            view.CheckRunning();
            std::vector<std::pair<CDiskBlockPos, uint256>> pending;
            {
                LOCK(cs_main);
                view.Rewind();
                const int height = int(view.history->blocks.size());
                if (height == chainActive.Height()) {
                    LOCK(pwalletMain->cs_wallet);
                    LOCK(cs_nWalletUnlockTime);
                    LOCK(mempool.cs);
                    view.Scan();
                    return;
                }
                const int end = std::min(chainActive.Height(), height+int(job.slice));
                for (int h = height+1; h <= end; ++h)
                    pending.emplace_back(chainActive[h]->GetBlockPos(), chainActive[h]->GetBlockHash());
            }
            // Copy disk locations, never mutable chain-index pointers. Bound
            // repeated work even if a fork invalidates each checkpoint.
            WalletCheck(view.blocksRead + pending.size() <= 8192);
            for (const auto& item : pending) view.Append(item.first, item.second);
            {
                LOCK(cs_main);
                view.Rewind();
                if (view.history->blocks.empty() || view.history->blocks.size() == size_t(chainActive.Height()) || job.slice == 4096)
                    continue;
            }
            if (job.Automatic()) {
                Persist(view, job);
                continue;
            }
            CKeyingMaterial snapshot = view.Checkpoint(job.shard, job.slice);
            std::unique_lock<std::mutex> guard(mutex);
            job.saved.swap(snapshot);
            job.height = view.history->blocks.size();
            job.state = "paused";
            wake.wait(guard, [&] { return job.cancel || job.state != "paused"; });
            CKeyingMaterial().swap(job.saved);
        }
    }

    void Run(std::shared_ptr<Job> job)
    {
        bool ok = false;
        try {
            AccountView view(job->account, true, &job->cancel, job->shard);
            if (job->fromDisk) {
                job->restored = view.Recover(job->saved);
                CKeyingMaterial().swap(job->saved);
            }
            Scan(view, *job);
            if (job->Automatic() && !view.history->blocks.empty()) Persist(view, *job);
            view.CheckRunning();
            job->tip = view.tip;
            job->reads = view.blocksRead;
            job->pages = view.pagesRead;
            job->source = view.source;
            job->confirmed = view.confirmed;
            job->available = view.available;
            job->rows = std::move(view.rows);
            ok = true;
        } catch (...) {
            // Never return an exception, partial balance or partial page.
        }
        std::lock_guard<std::mutex> guard(mutex);
        // Also erase a restored prefix if derivation or disk reads threw.
        CKeyingMaterial().swap(job->saved);
        job->state = job->cancel ? "cancelled" : (ok ? "complete" : "failed");
        --busy;
    }

    void Clear()
    {
        for (auto& item : jobs) item.second->cancel = true;
        jobs.clear();
        wake.notify_all();
    }

public:
    ~DiscoveryWorker() { Shutdown(); }

    void Forget()
    {
        std::lock_guard<std::mutex> guard(mutex);
        Clear();
    }

    void Shutdown()
    {
        std::vector<std::thread> joining;
        {
            std::lock_guard<std::mutex> guard(mutex);
            closing = true;
            Clear();
            joining.swap(workers);
        }
        for (auto& worker : joining) worker.join();
    }

private:
    // Construct and authenticate the entire request before replacing handles.
    // The caller holds both wallet locks, so no worker can persist during launch.
    UniValue Launch(const std::vector<std::shared_ptr<Job>>& pending)
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        WatchLock();
        std::lock_guard<std::mutex> guard(mutex);
        PlanCheck(!busy && !closing, "Scan unavailable or already running");
        for (auto& worker : workers) worker.join();
        workers.clear();
        workers.reserve(pending.size());
        Clear();
        UniValue ids(UniValue::VARR);
        try {
            for (const auto& job : pending) {
                WalletCheck(jobs.emplace(job->id, job).second);
                ids.push_back(HexStr(job->id));
                workers.emplace_back(&DiscoveryWorker::Run, this, job);
                ++busy;
            }
        } catch (...) {
            Clear();
            throw;
        }
        return ids;
    }

public:
    UniValue Start(const std::vector<uint32_t>& accounts, uint32_t shard, uint32_t slice,
                   CKeyingMaterial saved = {}, uint32_t autoSlot = CHECKPOINT_TOTAL)
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        RequireCustody();
        const bool automatic = autoSlot != CHECKPOINT_TOTAL;
        PlanCheck(!automatic || (autoSlot >= CHECKPOINT_SLOTS && autoSlot < CHECKPOINT_TOTAL &&
                  accounts.size() <= CHECKPOINT_TOTAL-autoSlot && slice >= 16), "Invalid autosave range");
        std::vector<std::shared_ptr<Job>> pending;
        for (uint32_t account : accounts) {
            auto job = std::make_shared<Job>(account, shard, slice, autoSlot);
            if (automatic) ++autoSlot;
            job->fromDisk = !saved.empty();
            job->saved.swap(saved);
            pending.push_back(job);
        }
        return Launch(pending);
    }

    UniValue RestoreBatch(const UniValue& rows)
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        RequireCustody();
        PlanCheck(rows.isArray() && rows.size() && rows.size() <= SCAN_WORKERS, "Expected one to four records");
        std::set<uint32_t> seenSlots, seenAccounts;
        std::vector<std::shared_ptr<Job>> pending;
        const CKeyingMaterial profile = LoadProfile();
        for (size_t i = 0; i < rows.size(); ++i) {
            const auto& row = rows[i];
            PlanCheck(row.isArray() && row.size() == 4 && row[0].isStr(), "Expected mode, slot, account and shard");
            const bool automatic = row[0].get_str() == "auto";
            const uint32_t slot = PathNumber(row[1]), account = PathNumber(row[2]);
            const uint32_t shard = row[3].isNull() ? INDEX_SHARDS : PathNumber(row[3]);
            PlanCheck((automatic || row[0].get_str() == "manual") &&
                      slot < (automatic ? SCAN_WORKERS : CHECKPOINT_SLOTS) &&
                      (row[3].isNull() || shard < INDEX_SHARDS), "Invalid restore scope");
            const uint32_t key = slot + (automatic ? CHECKPOINT_SLOTS : 0);
            PlanCheck(seenSlots.insert(key).second && seenAccounts.insert(account).second, "Duplicate slot or account");
            auto data = IndexDB().Restore(key);
            WalletCheck(data.size() == CHECKPOINT_BYTES && ReadBE32(data.data()) == account &&
                        ReadBE32(data.data()+4) == shard);
            const uint32_t slice = ReadBE32(data.data()+8), height = ReadBE32(data.data()+12);
            WalletCheck(slice >= (automatic ? 16U : 1U) && slice <= 4096 && height && height <= 4096);
            const uint32_t begin = shard == INDEX_SHARDS ? 0 : shard*SHARD_PATHS;
            const uint256 first = RecipientID(DualKey(profile, account, begin/2048, begin%2048).Script());
            WalletCheck(CRYPTO_memcmp(first.begin(), data.data()+16, 32) == 0);
            auto job = std::make_shared<Job>(account, shard, slice, automatic ? key : CHECKPOINT_TOTAL);
            job->fromDisk = true;
            job->saved.swap(data);
            pending.push_back(job);
        }
        return Launch(pending);
    }

    void CheckIdle(uint32_t slot)
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        std::lock_guard<std::mutex> guard(mutex);
        for (const auto& entry : jobs)
            PlanCheck(entry.second->autoSlot != slot || entry.second->state != "running",
                      "Cancel active autosave before discarding");
    }

    void Save(const uint256& id, uint32_t slot)
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        RequireCustody();
        CKeyingMaterial snapshot;
        {
            std::lock_guard<std::mutex> guard(mutex);
            auto it = jobs.find(id);
            PlanCheck(it != jobs.end() && it->second->state == "paused", "Expected paused scan");
            snapshot = it->second->saved;
        }
        IndexDB().Save(slot, snapshot);
    }

    UniValue Resume(const uint256& id)
    {
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        RequireCustody();
        std::lock_guard<std::mutex> guard(mutex);
        auto it = jobs.find(id);
        PlanCheck(it != jobs.end() && it->second->state == "paused", "Expected paused scan");
        it->second->state = "running";
        wake.notify_all();
        return UniValue(true);
    }

    UniValue Read(const uint256& id, uint32_t offset, bool cancel)
    {
        std::shared_ptr<Job> job;
        UniValue out(UniValue::VOBJ);
        {
            std::lock_guard<std::mutex> guard(mutex);
            auto it = jobs.find(id);
            PlanCheck(it != jobs.end(), "Unknown scan");
            job = it->second;
            if (cancel) {
                job->cancel = true;
                jobs.erase(it);
                wake.notify_all();
                return UniValue(true);
            }
            out.pushKV("state", job->state);
            if (job->state == "paused") out.pushKV("checkpoint_height", int64_t(job->height));
            if (job->state != "complete") return out;
        }
        LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
        RequireCustody();
        PlanCheck(!job->cancel && offset <= job->rows.size(), "Invalid or expired scan page");
        UniValue page(UniValue::VARR);
        const uint32_t end = std::min<uint32_t>(offset+256, job->rows.size());
        for (uint32_t i = offset; i < end; ++i) page.push_back(job->rows[i]);
        out.pushKV("account", int64_t(job->account));
        if (job->Automatic()) {
            out.pushKV("auto_slot", int64_t(job->autoSlot-CHECKPOINT_SLOTS));
            out.pushKV("checkpoint_writes", int64_t(job->writes));
        }
        if (job->shard < INDEX_SHARDS) out.pushKV("shard", int64_t(job->shard));
        out.pushKV("index_source", job->source);
        out.pushKV("shards_read", int64_t(job->pages));
        if (job->fromDisk) out.pushKV("restored_height", int64_t(job->restored));
        out.pushKV("bestblock", job->tip.GetHex());
        out.pushKV("blocks_read", int64_t(job->reads));
        out.pushKV("confirmed_koinu", job->confirmed);
        out.pushKV("available_koinu", job->available);
        out.pushKV("count", int64_t(job->rows.size()));
        out.pushKV("outputs", page);
        return out;
    }
};

static DiscoveryWorker& Scanner()
{
    static DiscoveryWorker scanner;
    return scanner;
}

static void ForgetScan() { Scanner().Forget(); }

static UniValue StartScan(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "startdualscan account");
    const UniValue ids = Scanner().Start({PathNumber(request.params[0])}, INDEX_SHARDS, 4096);
    return ids[0];
}

static UniValue Batch(const JSONRPCRequest& request, bool automatic)
{
    CheckHDRequest(request, 3, automatic ? "startdualautoscan accounts blocks_per_slice shard_or_null" :
                                        "startdualbatch accounts blocks_per_slice shard_or_null");
    const auto& values = request.params[0];
    PlanCheck(values.isArray() && values.size() && values.size() <= SCAN_WORKERS, "Expected one to four accounts");
    std::vector<uint32_t> accounts;
    for (size_t i = 0; i < values.size(); ++i) {
        const uint32_t account = PathNumber(values[i]);
        PlanCheck(std::find(accounts.begin(), accounts.end(), account) == accounts.end(), "Duplicate account");
        accounts.push_back(account);
    }
    const uint32_t slice = PathNumber(request.params[1]);
    PlanCheck(slice && slice <= 4096, "Invalid block slice");
    const bool full = request.params[2].isNull();
    const uint32_t shard = full ? INDEX_SHARDS : PathNumber(request.params[2]);
    PlanCheck(full || shard < INDEX_SHARDS, "Invalid shard");
    return Scanner().Start(accounts, shard, slice, {}, automatic ? CHECKPOINT_SLOTS : CHECKPOINT_TOTAL);
}

static UniValue StartBatch(const JSONRPCRequest& request) { return Batch(request, false); }
static UniValue StartAuto(const JSONRPCRequest& request) { return Batch(request, true); }

// A successful signature can leave the process before the transaction is
// broadcast. Commit all input holds and any change path together.
class PlanDB : public InputDB
{
    static std::pair<std::string, uint64_t> Key(uint32_t account, uint32_t index)
    {
        return std::make_pair(std::string("pqchange1"), (uint64_t(account) << 32) | index);
    }
public:
    uint32_t Next(uint32_t account, const AccountView& view)
    {
        for (uint32_t i = 0; i < 2048; ++i)
            if (!view.seen.count({1, i}) && !Present(Key(account, i))) return i;
        throw JSONRPCError(RPC_WALLET_ERROR, "Change branch exhausted");
    }
    uint256 Revision()
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        uint256 last;
        const std::string key("pqlastplan1");
        if (Present(key)) WalletCheck(Read(key, last));
        return last;
    }

    void Reserve(uint32_t account, const std::vector<OwnedCoin>& inputs, uint32_t index,
                 const uint256& plan, const uint256& txid)
    {
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn != nullptr);
        std::vector<COutPoint> points;
        for (const auto& coin : inputs) {
            WalletCheck(Write(InputKey(coin.point), plan, false));
            points.push_back(coin.point);
        }
        if (index < 2048) WalletCheck(Write(Key(account, index), plan, false));
        WalletCheck(Write(std::make_pair(std::string("pqplan1"), plan), points, false) &&
                    Write(std::make_pair(std::string("pqspend1"), plan), txid, false) &&
                    Write(std::string("pqlastplan1"), plan) && TxnCommit());
        IncrementUpdateCounter();
    }

    // A zero vector length makes old readers reject an archive. Keep the
    // original input order and every forward guard, including after a fork.
    struct InputList
    {
        std::vector<COutPoint> points;
        bool archived = false;
        uint256 txid;
        std::pair<int, uint256> anchor;

        template <typename Stream> void Serialize(Stream& stream) const
        {
            static_assert(MAX_DUAL_INPUTS <= 8, "Archive mask width");
            WalletCheck(archived && !points.empty() && points.size() <= MAX_DUAL_INPUTS);
            uint8_t repeat = 0;
            for (size_t i = 1; i < points.size(); ++i)
                if (points[i].hash == points[i-1].hash) repeat |= 1U << i;
            stream << uint8_t(0) << uint8_t(1) << uint8_t(points.size()) << repeat << txid << anchor;
            for (size_t i = 0; i < points.size(); ++i) {
                if (!(repeat & (1U << i))) stream << points[i].hash;
                stream << points[i].n;
            }
        }

        template <typename Stream> void Unserialize(Stream& stream)
        {
            uint64_t n = ReadCompactSize(stream);
            archived = !n;
            uint8_t repeat = 0;
            if (archived) {
                uint8_t version, count;
                stream >> version >> count >> repeat >> txid >> anchor;
                n = count;
                if (version != 1 || anchor.first < 0 || anchor.first > 4096 ||
                    (repeat & 1) || n > MAX_DUAL_INPUTS || (repeat >> n))
                    throw std::ios_base::failure("Invalid reservation archive");
            }
            if (!n || n > MAX_DUAL_INPUTS)
                throw std::ios_base::failure("Invalid reservation size");
            points.resize(n);
            std::set<COutPoint> unique;
            for (size_t i = 0; i < n; ++i) {
                if (repeat & (1U << i)) points[i].hash = points[i-1].hash;
                else {
                    stream >> points[i].hash;
                    if (archived && i && points[i].hash == points[i-1].hash)
                        throw std::ios_base::failure("Noncanonical reservation archive");
                }
                stream >> points[i].n;
                if (!unique.insert(points[i]).second)
                    throw std::ios_base::failure("Duplicate reservation input");
            }
            if (stream.size()) throw std::ios_base::failure("Trailing reservation bytes");
        }
    };

    struct Status
    {
        std::string state;
        int depth = 0;
        uint256 txid;
        bool tracked = false;
        InputList list;
    };

    static void CheckInputs(const CTransaction& tx, const InputList& list)
    {
        WalletCheck(tx.vin.size() == list.points.size());
        for (size_t i = 0; i < tx.vin.size(); ++i)
            WalletCheck(tx.vin[i].prevout == list.points[i]);
    }

    Status Inspect(const uint256& plan)
    {
        AssertLockHeld(cs_main);
        AssertLockHeld(pwalletMain->cs_wallet);
        AssertLockHeld(mempool.cs);
        const auto key = std::make_pair(std::string("pqplan1"), plan);
        const auto spend = std::make_pair(std::string("pqspend1"), plan);
        Status result;
        PlanCheck(Present(key), "Unknown input reservation");
        WalletCheck(Read(key, result.list));
        if (result.list.archived) {
            WalletCheck(!Present(spend) && !Present(AnchorKey(plan)));
            result.txid = result.list.txid;
            result.tracked = true;
        } else {
            result.tracked = Present(spend);
            if (result.tracked) WalletCheck(Read(spend, result.txid));
        }

        bool missing = false, pending = false;
        for (const auto& point : result.list.points) {
            uint256 owner;
            CCoins coins;
            WalletCheck(Held(point, owner) && owner == plan);
            if (!pcoinsTip->GetCoins(point.hash, coins) || !coins.IsAvailable(point.n)) {
                missing = true;
                continue;
            }
            mempool.pruneSpent(point.hash, coins);
            if (!coins.IsAvailable(point.n)) pending = true;
        }
        // Pre-upgrade records can still be released under the original
        // rules, but have no recorded txid to justify retirement.
        if (!missing) {
            result.state = pending ? "blocked" : "held";
            if (pending && result.tracked) {
                const CTransactionRef tx = mempool.get(result.txid);
                if (tx) {
                    CheckInputs(*tx, result.list);
                    result.state = "pending";
                }
            }
            return result;
        }
        result.state = "unavailable";
        if (!result.tracked) return result;

        // Never interpret a missing UTXO as confirmation. Check the actual
        // transaction on the active chain, even when its outputs are spent.
        WalletCheck(chainActive.Height() <= 4096);
        uint64_t used = 0;
        for (int h = chainActive.Height(); h > 0; --h) {
            CBlock block;
            WalletCheck(ReadBlockFromDisk(block, chainActive[h], Params().GetConsensus(h)));
            used += ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION);
            WalletCheck(used <= 64 * 1024 * 1024);
            for (const auto& tx : block.vtx) {
                if (tx->GetHash() == result.txid) {
                    CheckInputs(*tx, result.list);
                    result.state = "confirmed";
                    result.depth = chainActive.Height()-h+1;
                    return result;
                }
                for (const auto& in : tx->vin) {
                    const auto& points = result.list.points;
                    if (std::find(points.begin(), points.end(), in.prevout) != points.end()) {
                        result.state = "conflicted";
                        return result;
                    }
                }
            }
        }
        return result;
    }

    // Retirement is a chain-relative marker. The underlying input guards
    // stay in the wallet, so even the legacy signer is safe before a scan.
    static std::pair<std::string, uint256> AnchorKey(const uint256& plan)
    {
        return std::make_pair(std::string("pqretired1"), plan);
    }

    bool Retired(const uint256& plan, const InputList& list)
    {
        auto anchor = list.anchor;
        if (!list.archived) {
            if (!Present(AnchorKey(plan))) return false;
            WalletCheck(Read(AnchorKey(plan), anchor) && anchor.first >= 0);
        }
        const CBlockIndex* block = chainActive[anchor.first];
        return block && block->GetBlockHash() == anchor.second;
    }

    void Retire(const uint256& plan, const Status& status)
    {
        InputList archive = status.list;
        archive.archived = true;
        archive.txid = status.txid;
        archive.anchor = std::make_pair(chainActive.Height(), chainActive.Tip()->GetBlockHash());
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn && Write(std::make_pair(std::string("pqplan1"), plan), archive));
        if (!status.list.archived) WalletCheck(Erase(std::make_pair(std::string("pqspend1"), plan)));
        if (Present(AnchorKey(plan))) WalletCheck(Erase(AnchorKey(plan)));
        WalletCheck(TxnCommit());
        IncrementUpdateCounter();
    }

    void Remove(const uint256& plan, const Status& status)
    {
        AssertLockHeld(pwalletMain->cs_wallet);
        activeTxn = bitdb.TxnBegin(DB_TXN_SYNC);
        WalletCheck(activeTxn != nullptr);
        for (const auto& point : status.list.points) {
            uint256 owner;
            WalletCheck(Held(point, owner) && owner == plan && Erase(InputKey(point)));
        }
        // Never recycle a revealed change script or rewind the revision.
        if (Present(AnchorKey(plan))) WalletCheck(Erase(AnchorKey(plan)));
        if (status.tracked && !status.list.archived) WalletCheck(Erase(std::make_pair(std::string("pqspend1"), plan)));
        WalletCheck(Erase(std::make_pair(std::string("pqplan1"), plan)) && TxnCommit());
        IncrementUpdateCounter();
    }
};

static uint256 ReservationID(const UniValue& value)
{
    PlanCheck(value.isStr() && value.get_str().size() == 64 && IsHex(value.get_str()), "Invalid reservation ID");
    return uint256(ParseHex(value.get_str()));
}

static UniValue ReadScan(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 2, "getdualscan scan_id offset");
    return Scanner().Read(ReservationID(request.params[0]), PathNumber(request.params[1]), false);
}

static uint32_t CheckpointSlot(const UniValue& value, bool automatic = false)
{
    const uint32_t slot = PathNumber(value);
    PlanCheck(slot < (automatic ? SCAN_WORKERS : CHECKPOINT_SLOTS), "Invalid checkpoint slot");
    return slot;
}

static UniValue SaveScan(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 2, "savedualscan scan_id slot");
    Scanner().Save(ReservationID(request.params[0]), CheckpointSlot(request.params[1]));
    return UniValue(true);
}

static UniValue RestoreCheckpoint(const JSONRPCRequest& request, bool automatic)
{
    CheckHDRequest(request, 1, automatic ? "restoredualautoscan slot" : "restoredualscan slot");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    const uint32_t slot = CheckpointSlot(request.params[0], automatic) + (automatic ? CHECKPOINT_SLOTS : 0);
    CKeyingMaterial data = IndexDB().Restore(slot);
    WalletCheck(data.size() == CHECKPOINT_BYTES);
    const uint32_t account = ReadBE32(data.data());
    const uint32_t shard = ReadBE32(data.data()+4);
    const uint32_t slice = ReadBE32(data.data()+8);
    WalletCheck(shard <= INDEX_SHARDS && slice && slice <= 4096);
    const UniValue ids = Scanner().Start({account}, shard, slice, std::move(data),
                                         automatic ? slot : CHECKPOINT_TOTAL);
    return ids[0];
}

static UniValue RestoreBatch(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "restoredualbatch records");
    return Scanner().RestoreBatch(request.params[0]);
}

static UniValue RestoreScan(const JSONRPCRequest& request) { return RestoreCheckpoint(request, false); }
static UniValue RestoreAuto(const JSONRPCRequest& request) { return RestoreCheckpoint(request, true); }

static UniValue DiscardCheckpoint(const JSONRPCRequest& request, bool automatic)
{
    CheckHDRequest(request, 1, automatic ? "discarddualautoscan slot" : "discarddualcheckpoint slot");
    LOCK2(pwalletMain->cs_wallet, cs_nWalletUnlockTime);
    RequireCustody();
    const uint32_t slot = CheckpointSlot(request.params[0], automatic) + (automatic ? CHECKPOINT_SLOTS : 0);
    if (automatic) Scanner().CheckIdle(slot);
    IndexDB().Discard(slot);
    return UniValue(true);
}

static UniValue DiscardScan(const JSONRPCRequest& request) { return DiscardCheckpoint(request, false); }
static UniValue DiscardAuto(const JSONRPCRequest& request) { return DiscardCheckpoint(request, true); }

static UniValue ResumeScan(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "resumedualscan scan_id");
    return Scanner().Resume(ReservationID(request.params[0]));
}

static UniValue CancelScan(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 1, "canceldualscan scan_id");
    LOCK(pwalletMain->cs_wallet);
    return Scanner().Read(ReservationID(request.params[0]), 0, true);
}

static UniValue Reservation(const JSONRPCRequest& request, bool retire)
{
    CheckHDRequest(request, retire ? 3 : 1, retire ?
        "retiredualinputs plan_id bestblock acknowledge_deep_reorg_risk" : "getdualreservation plan_id");
    const uint256 plan = ReservationID(request.params[0]);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    RequireCustody();
    WalletCheck(chainActive.Tip() != nullptr);
    const std::string tip = chainActive.Tip()->GetBlockHash().GetHex();
    PlanDB db;
    const auto status = db.Inspect(plan);
    RequireCustody();
    // An experimental retention threshold, never a claim of finality.
    const bool retired = status.state == "confirmed" && db.Retired(plan, status.list);
    const bool eligible = !retired && status.state == "confirmed" && status.depth >= 6;
    if (retire) {
        PlanCheck(eligible && request.params[1].isStr() && request.params[1].get_str() == tip &&
                  request.params[2].isBool() && request.params[2].get_bool(),
                  "Expected mature reservation, reviewed tip and explicit reorg acknowledgement");
        db.Retire(plan, status);
        return UniValue(true);
    }
    UniValue out(UniValue::VOBJ);
    out.pushKV("state", retired ? std::string("retired") : status.state);
    out.pushKV("confirmations", status.depth);
    out.pushKV("bestblock", tip);
    out.pushKV("can_retire", eligible);
    if (status.list.archived)
        out.pushKV("archive_bytes", int64_t(::GetSerializeSize(status.list, SER_DISK, CLIENT_VERSION)));
    if (status.tracked) out.pushKV("txid", status.txid.GetHex());
    return out;
}

static UniValue GetReservation(const JSONRPCRequest& request) { return Reservation(request, false); }
static UniValue RetireInputs(const JSONRPCRequest& request) { return Reservation(request, true); }

static UniValue ReleaseInputs(const JSONRPCRequest& request)
{
    CheckHDRequest(request, 2, "releasedualinputs plan_id acknowledge_signed_tx_remains_valid");
    PlanCheck(request.params[0].isStr() && request.params[1].isBool() && request.params[1].get_bool(),
              "Acknowledge that signed bytes remain valid");
    const uint256 plan = ReservationID(request.params[0]);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    RequireCustody();
    PlanDB db;
    const auto status = db.Inspect(plan);
    PlanCheck(status.state == "held", "Input unavailable, spent or pending");
    RequireCustody();
    db.Remove(plan, status);
    return UniValue(true);
}

struct DualPlan
{
    CMutableTransaction tx;
    std::vector<OwnedCoin> inputs;
    CAmount target = 0, fee = 0, change = 0, rate = 0, limit = 0;
    uint32_t changeIndex = 2048;
    unsigned int maxBytes = 0, changeOutput = 0;

    DualPlan(const UniValue& recipients, const UniValue& cap)
    {
        tx.nVersion = 2;
        PlanCheck(recipients.isArray() && !recipients.empty() && recipients.size() < MAX_DUAL_OUTPUTS &&
                  cap.isNum() && ParseInt64(cap.getValStr(), &limit) && limit > 0 && limit <= maxTxFee,
                  "Expected one to eight recipients and a positive fee cap within wallet policy");
        std::set<Bytes> unique;
        for (size_t i = 0; i < recipients.size(); ++i) {
            const UniValue& r = recipients[i];
            CAmount value;
            PlanCheck(r.isObject() && r.size() == 3 && r["script"].isStr() && r["recipient_id"].isStr() &&
                      r["amount_koinu"].isNum() && ParseInt64(r["amount_koinu"].getValStr(), &value) &&
                      value > 0 && value >= std::max(CWallet::discardThreshold, nDustLimit) && value <= MAX_MONEY-target,
                      "Invalid recipient or amount");
            const CScript dest = CheckedRecipient(r["script"].get_str(), r["recipient_id"].get_str());
            PlanCheck(unique.insert(ToByteVector(dest)).second, "Duplicate recipient");
            tx.vout.emplace_back(value, dest);
            target += value;
        }
    }

    // Legacy v2, one-byte counts, 3-byte CompactSize for a 3864-byte
    // maximum scriptSig (73-byte ECDSA push, compressed key, eight PQ pushes).
    static unsigned int Bound(unsigned int n, unsigned int m)
    {
        return 10 + 3907*n + 77*m;
    }

    CAmount Estimate(unsigned int n, unsigned int m) const
    {
        return (rate * Bound(n, m) + 999) / 1000;
    }

    static bool MakeChange(CAmount remainder, CAmount withChange)
    {
        // Core allows all three dust settings to be zero. Check by
        // subtraction so even a high configured threshold cannot overflow.
        return remainder > withChange &&
               remainder - withChange >= std::max(CWallet::discardThreshold, nDustLimit);
    }

    // Use a private, reproducible position so a preview and its signature
    // agree without exposing a fixed change slot or storing a preview nonce.
    unsigned int Position(const CKeyingMaterial& profile, uint32_t account) const
    {
        static const unsigned char tag[] = "dogecoin-pq:regtest:change-position:v1";
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s.write(reinterpret_cast<const char*>(tag), sizeof(tag));
        s << account << changeIndex << tx;
        CKeyingMaterial mac(32);
        size_t len = 0;
        WalletCheck(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, profile.data(), profile.size(),
                              reinterpret_cast<const unsigned char*>(s.data()), s.size(),
                              mac.data(), mac.size(), &len) && len == mac.size());
        return ReadBE32(mac.data()) % (tx.vout.size()+1);
    }

    // Minimize the fee actually charged (including any discarded remainder),
    // then prefer fewer inputs and smaller change. Keep the first exact tie.
    void Choose(const std::vector<OwnedCoin>& coins)
    {
        std::vector<size_t> best, candidate;
        auto consider = [&](CAmount sum) {
            if (sum < target) return;
            const auto n = candidate.size();
            const CAmount rest = sum-target;
            const CAmount extra = Estimate(n, tx.vout.size()+1);
            const CAmount cost = MakeChange(rest, extra) ? extra : rest;
            if (cost > limit || cost < Estimate(n, tx.vout.size())) return;
            const CAmount back = rest-cost;
            if (!best.empty() && std::make_tuple(cost, n, back) >=
                                 std::make_tuple(fee, best.size(), change)) return;
            best = candidate;
            fee = cost;
            change = back;
        };
        for (size_t i = 0; i < coins.size(); ++i) {
            candidate = {i};
            consider(coins[i].prev.nValue);
        }
        // For each first coin, check the two breakpoints for the second:
        // the cheapest no-change pair and the smallest viable change pair.
        const CAmount dust = std::max<CAmount>(1, std::max(CWallet::discardThreshold, nDustLimit));
        for (size_t i = 0; i+1 < coins.size(); ++i) {
            for (bool withChange : {false, true}) {
                const CAmount base = Estimate(2, tx.vout.size()+int(withChange));
                const CAmount minimum = withChange ? dust : 0;
                if (base > limit || base > MAX_MONEY-target || minimum > MAX_MONEY-target-base) continue;
                const CAmount need = target+base+minimum-coins[i].prev.nValue;
                const auto begin = coins.begin()+i+1;
                const auto end = std::partition_point(begin, coins.end(),
                    [need](const OwnedCoin& c) { return c.prev.nValue >= need; });
                if (end == begin) continue;
                candidate = {i, size_t(end-coins.begin()-1)};
                consider(coins[i].prev.nValue + (end-1)->prev.nValue);
            }
        }
        // Bound the higher-order search regardless of wallet size. Includes
        // every largest-first prefix; no claim of global optimality.
        candidate.clear();
        const size_t width = std::min<size_t>(16, coins.size());
        auto visit = [&](auto&& self, size_t start, CAmount sum) -> void {
            for (size_t i = start; i < width; ++i) {
                const CAmount next = sum + coins[i].prev.nValue;
                candidate.push_back(i);
                if (candidate.size() >= 3) consider(next);
                if (candidate.size() < MAX_DUAL_INPUTS &&
                    (best.empty() || Estimate(candidate.size()+1, tx.vout.size()) <= fee))
                    self(self, i+1, next);
                candidate.pop_back();
            }
        };
        visit(visit, 0, 0);
        PlanCheck(!best.empty(), "Insufficient available funds or fee budget");
        for (const auto i : best) inputs.push_back(coins[i]);
    }

    void Select(AccountView& view, uint32_t account)
    {
        for (const CTxOut& out : tx.vout)
            PlanCheck(!view.history->Contains(RecipientID(out.scriptPubKey)), "Use a different recipient account");
        const int64_t poolMB = GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE);
        WalletCheck(poolMB > 0 && uint64_t(poolMB) <= SIZE_MAX/1000000);
        rate = std::max({CWallet::minTxFee.GetFeePerK(), minRelayTxFeeRate.GetFeePerK(),
                         payTxFee.GetFeePerK(), mempool.GetMinFee(size_t(poolMB)*1000000).GetFeePerK()});
        WalletCheck(rate > 0 && rate <= (INT64_MAX-999)/Bound(MAX_DUAL_INPUTS, MAX_DUAL_OUTPUTS));
        std::sort(view.coins.begin(), view.coins.end(), [](const OwnedCoin& a, const OwnedCoin& b) {
            if (a.prev.nValue != b.prev.nValue) return a.prev.nValue > b.prev.nValue;
            return a.point < b.point;
        });
        Choose(view.coins);
        for (const auto& coin : inputs) tx.vin.emplace_back(coin.point);
        if (change) {
            changeIndex = PlanDB().Next(account, view);
            const CKeyingMaterial profile = LoadProfile();
            const auto script = DualKey(profile, account, 1, changeIndex).Script();
            changeOutput = Position(profile, account);
            tx.vout.insert(tx.vout.begin()+changeOutput, CTxOut(change, script));
        }
        maxBytes = Bound(inputs.size(), tx.vout.size());
        WalletCheck(fee >= CWallet::GetRequiredFee(tx, maxBytes) && fee <= limit);
    }

    uint256 ID(const uint256& tip, uint32_t account) const
    {
        static const unsigned char domain[] = "dogecoin-pq:regtest:dual-plan:v2";
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
        s << tip << account << PlanDB().Revision() << rate << limit << changeIndex << tx;
        for (const auto& coin : inputs) s << coin.prev << coin.path.branch << coin.path.index;
        uint256 hash;
        CSHA256().Write(domain, sizeof(domain)).Write(reinterpret_cast<const unsigned char*>(s.data()), s.size()).Finalize(hash.begin());
        return hash;
    }
};

static UniValue PlanPayment(const JSONRPCRequest& request, bool sign)
{
    CheckHDRequest(request, sign ? 4 : 3, sign ?
        "signdualplan account recipients max_fee_koinu plan_id" :
        "plandualpayment account recipients max_fee_koinu");
    const uint32_t account = PathNumber(request.params[0]);
    DualPlan plan(request.params[1], request.params[2]);
    std::string expected;
    if (sign) {
        PlanCheck(request.params[3].isStr(), "Expected plan ID");
        expected = request.params[3].get_str();
        PlanCheck(expected.size() == 64 && IsHex(expected), "Invalid plan ID");
    }
    AccountView view(account, false);
    LOCK(cs_main);
    LOCK(pwalletMain->cs_wallet);
    LOCK(cs_nWalletUnlockTime);
    LOCK(mempool.cs);
    view.Scan();
    plan.Select(view, account);
    const uint256 id = plan.ID(view.tip, account);
    UniValue result(UniValue::VOBJ);
    result.pushKV("plan_id", HexStr(id));
    result.pushKV("bestblock", view.tip.GetHex());
    result.pushKV("account", int64_t(account));
    result.pushKV("unsigned_hex", EncodeHexTx(plan.tx));
    result.pushKV("max_bytes", int64_t(plan.maxBytes));
    result.pushKV("rate_koinu_per_kb", plan.rate);
    result.pushKV("fee_koinu", plan.fee);
    result.pushKV("change_koinu", plan.change);
    result.pushKV("payment_koinu", plan.target);
    if (plan.change) {
        result.pushKV("change_index", int64_t(plan.changeIndex));
        result.pushKV("change_vout", int64_t(plan.changeOutput));
        result.pushKV("change_script", HexStr(plan.tx.vout[plan.changeOutput].scriptPubKey));
    }
    UniValue rows(UniValue::VARR);
    for (const auto& coin : plan.inputs) {
        UniValue row(UniValue::VOBJ);
        row.pushKV("txid", coin.point.hash.GetHex());
        row.pushKV("vout", int64_t(coin.point.n));
        row.pushKV("value_koinu", coin.prev.nValue);
        row.pushKV("branch", int64_t(coin.path.branch));
        row.pushKV("index", int64_t(coin.path.index));
        rows.push_back(row);
    }
    result.pushKV("inputs", rows);
    if (!sign) return result;
    PlanCheck(CRYPTO_memcmp(id.begin(), ParseHex(expected).data(), 32) == 0, "Stale or mismatched plan");
    const CKeyingMaterial profile = LoadProfile();
    for (unsigned int i = 0; i < plan.inputs.size(); ++i) {
        const OwnedCoin& coin = plan.inputs[i];
        DualKey(profile, account, coin.path.branch, coin.path.index).Sign(plan.tx, coin.prev, i);
    }
    const std::string hex = EncodeHexTx(plan.tx);
    WalletCheck(hex.size()/2 <= plan.maxBytes);
    RequireCustody();
    PlanDB().Reserve(account, plan.inputs, plan.changeIndex, id, plan.tx.GetHash());
    result.pushKV("signed_hex", hex);
    return result;
}

static UniValue PreviewPayment(const JSONRPCRequest& request) { return PlanPayment(request, false); }
static UniValue SignPayment(const JSONRPCRequest& request) { return PlanPayment(request, true); }

static void RegisterSelection(CRPCTable& table)
{
    if (!HDEnabled() || !MultiEnabled()) return;
    RPCServer::OnStopped([] { Scanner().Shutdown(); });
    static const CRPCCommand commands[] = {
        {"regtest", "startdualautoscan", &StartAuto, false, {"accounts","blocks_per_slice","shard_or_null"}},
        {"regtest", "restoredualbatch", &RestoreBatch, false, {"records"}},
        {"regtest", "restoredualautoscan", &RestoreAuto, false, {"slot"}},
        {"regtest", "discarddualautoscan", &DiscardAuto, false, {"slot"}},
        {"regtest", "startdualbatch", &StartBatch, false, {"accounts","blocks_per_slice","shard_or_null"}},
        {"regtest", "savedualscan", &SaveScan, false, {"scan_id","slot"}},
        {"regtest", "restoredualscan", &RestoreScan, false, {"slot"}},
        {"regtest", "discarddualcheckpoint", &DiscardScan, false, {"slot"}},
        {"regtest", "resumedualscan", &ResumeScan, false, {"scan_id"}},
        {"regtest", "startdualscan", &StartScan, false, {"account"}},
        {"regtest", "getdualscan", &ReadScan, true, {"scan_id","offset"}},
        {"regtest", "canceldualscan", &CancelScan, false, {"scan_id"}},
        {"regtest", "getdualreservation", &GetReservation, true, {"plan_id"}},
        {"regtest", "retiredualinputs", &RetireInputs, false, {"plan_id","bestblock","acknowledge_deep_reorg_risk"}},
        {"regtest", "cleardualindex", &ClearIndex, false, {}},
        {"regtest", "releasedualinputs", &ReleaseInputs, false, {"plan_id","acknowledge_signed_tx_remains_valid"}},
        {"regtest", "discoverdualhd", &DiscoverDualHD, true, {"account"}},
        {"regtest", "plandualpayment", &PreviewPayment, false, {"account","recipients","max_fee_koinu"}},
        {"regtest", "signdualplan", &SignPayment, false, {"account","recipients","max_fee_koinu","plan_id"}}
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}

} // namespace pqregtest
#endif
