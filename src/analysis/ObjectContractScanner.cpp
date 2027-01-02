#include "nextdumper/analysis/ObjectContractScanner.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "nextdumper/common/UeHardcodedNames.hpp"

namespace nextdumper::analysis
{
    const char *ObjectHeaderOutcomeName(ObjectHeaderOutcome outcome)
    {
        switch (outcome)
        {
        case ObjectHeaderOutcome::Validated:
            return "validated";
        case ObjectHeaderOutcome::DerivedExceedsCount:
            return "derived-exceeds-count";
        case ObjectHeaderOutcome::CountUnreadable:
            return "count-unreadable";
        case ObjectHeaderOutcome::BoundaryChanged:
            return "header-changed-during-validation";
        case ObjectHeaderOutcome::CapacityContradicted:
            return "capacity-boundary-contradicted";
        case ObjectHeaderOutcome::FieldIdentityUnproven:
            return "field-identity-unproven";
        case ObjectHeaderOutcome::ReadIncomplete:
            return "scan-or-header-read-incomplete";
        case ObjectHeaderOutcome::FullScanRejected:
            return "full-scan-rejected";
        case ObjectHeaderOutcome::BudgetStarved:
            return "budget-starved";
        case ObjectHeaderOutcome::NotEvaluated:
            return "not-evaluated";
        }
        return "unknown";
    }

    namespace
    {
        constexpr size_t kChunkEvidenceCount = 8;
        constexpr int32_t kMaxElements = 0x08000000;
        constexpr int32_t kHeaderWindow = 0x60;
        constexpr size_t kReadChunkBytes = 64 * 1024;
        constexpr size_t kMaxFullScanEvidence = 4;
        constexpr size_t kMaxNamePoolWideSearchRecords = 8;

        std::optional<uintptr_t> AddOffset(uintptr_t base, int64_t offset)
        {
            if (offset >= 0)
            {
                if (static_cast<uint64_t>(offset) > UINTPTR_MAX)
                    return std::nullopt;
                const uintptr_t value = static_cast<uintptr_t>(offset);
                if (base > UINTPTR_MAX - value)
                    return std::nullopt;
                return base + value;
            }
            const uint64_t magnitude = static_cast<uint64_t>(-(offset + 1)) + 1;
            if (magnitude > UINTPTR_MAX)
                return std::nullopt;
            const uintptr_t value = static_cast<uintptr_t>(magnitude);
            if (base < value)
                return std::nullopt;
            return base - value;
        }

        class LimitedMemoryView final : public MemoryView
        {
        public:
            LimitedMemoryView(const MemoryView &source, uint64_t limit) : source_(source), limit_(limit) {}

            [[nodiscard]] bool IsInitialized() const override { return source_.IsInitialized(); }
            [[nodiscard]] bool IsReadable(uintptr_t address, size_t size) const override
            {
                return source_.IsReadable(address, size);
            }
            [[nodiscard]] bool IsExecutable(uintptr_t address, size_t size) const override
            {
                return source_.IsExecutable(address, size);
            }
            [[nodiscard]] std::span<const memory::MemoryRegion> Regions() const override { return source_.Regions(); }
            [[nodiscard]] uint64_t AddressSpaceGeneration() const override { return source_.AddressSpaceGeneration(); }
            [[nodiscard]] memory::ReadResult ReadBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, false);
            }
            [[nodiscard]] memory::ReadResult ReadFreshBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, true);
            }
            [[nodiscard]] uint64_t Operations() const { return operations_; }
            [[nodiscard]] bool Exhausted() const { return exhausted_; }

        private:
            memory::ReadResult Read(uintptr_t address, void *buffer, size_t size, bool fresh) const
            {
                if (operations_ >= limit_)
                {
                    exhausted_ = true;
                    return {memory::ReadError::ProbeLimit, address, size, 0};
                }
                ++operations_;
                return fresh ? source_.ReadFreshBytes(address, buffer, size) : source_.ReadBytes(address, buffer, size);
            }

            const MemoryView &source_;
            uint64_t limit_;
            mutable uint64_t operations_ = 0;
            mutable bool exhausted_ = false;
        };

        bool ReadExact(const MemoryView &memory, uintptr_t address, void *buffer, size_t size)
        {
            return memory.ReadBytes(address, buffer, size).Ok();
        }

        bool ReadPointer(const MemoryView &memory, uintptr_t address, uintptr_t &value)
        {
            return ReadExact(memory, address, &value, sizeof(value));
        }

        bool ReadInt32(const MemoryView &memory, uintptr_t address, int32_t &value)
        {
            return ReadExact(memory, address, &value, sizeof(value));
        }

        bool Overlaps(int32_t leftOffset, int32_t leftSize, int32_t rightOffset, int32_t rightSize)
        {
            return leftOffset < rightOffset + rightSize && rightOffset < leftOffset + leftSize;
        }

        bool IsLikelyObject(const MemoryView &memory, uintptr_t object, bool *readFailed = nullptr)
        {
            if (object == 0)
                return false;
            if (!memory.IsReadable(object, sizeof(uintptr_t)))
            {
                if (readFailed)
                    *readFailed = true;
                return false;
            }
            uintptr_t vtable = 0;
            uintptr_t function = 0;
            if (!ReadPointer(memory, object, vtable))
            {
                if (readFailed)
                    *readFailed = true;
                return false;
            }
            if (vtable == 0)
                return false;
            if (!memory.IsReadable(vtable, sizeof(uintptr_t)))
            {
                if (readFailed)
                    *readFailed = true;
                return false;
            }
            if (!ReadPointer(memory, vtable, function))
            {
                if (readFailed)
                    *readFailed = true;
                return false;
            }
            return function != 0 && memory.IsExecutable(function, sizeof(uintptr_t));
        }

        class NameResolver
        {
        public:
            NameResolver(const MemoryView &memory, const NameStoreView &view, const NameTextCodec &decoder)
                : memory_(memory), view_(view), decoder_(decoder)
            {
            }

            [[nodiscard]] bool Available() const
            {
                if (!view_.Complete())
                    return false;
                if (view_.Family == NameStoreFamily::Array)
                    return view_.Array.SlotStride >= static_cast<int32_t>(sizeof(uintptr_t));
                return view_.Family == NameStoreFamily::Pool && view_.Pool.BlocksBit <= 24 &&
                       view_.Pool.EntryStride <= 64 && view_.Pool.HeaderOffset <= 64 &&
                       view_.Pool.StringOffset <= 128 && view_.Pool.LengthShift < 16 &&
                       view_.PublishedBlocks <= (uint64_t{1} << (31 - view_.Pool.BlocksBit));
            }

            bool Resolve(int32_t index, std::string &out)
            {
                if (!Available() || index < 0)
                    return false;
                const auto cached = cache_.find(index);
                if (cached != cache_.end())
                {
                    out = cached->second;
                    return true;
                }
                const uint32_t stable = static_cast<uint32_t>(index);
                const bool resolved = view_.Family == NameStoreFamily::Array
                                          ? ResolveArray(stable, out)
                                          : ResolvePool(stable, out);
                if (!resolved)
                    return false;
                if (cache_.size() < 4096)
                    cache_.emplace(index, out);
                return true;
            }

        private:
            bool ResolvePool(uint32_t stable, std::string &out) const
            {
                const NamePoolFields &fields = view_.Pool;
                const int32_t blockIndex = static_cast<int32_t>(stable >> fields.BlocksBit);
                if (blockIndex < 0 || static_cast<uint32_t>(blockIndex) >= view_.PublishedBlocks)
                    return false;
                const uint32_t within = stable & ((uint32_t{1} << fields.BlocksBit) - 1u);
                const uint64_t blockBytes = (uint64_t{1} << fields.BlocksBit) * fields.EntryStride;
                const uint64_t publishedBytes = static_cast<uint32_t>(blockIndex) + 1 == view_.PublishedBlocks
                                                    ? view_.PublishedByteCursor
                                                    : blockBytes;
                const uint64_t offset = static_cast<uint64_t>(within) * fields.EntryStride;
                if (publishedBytes > blockBytes || publishedBytes % static_cast<uint32_t>(fields.EntryStride) != 0 ||
                    offset >= publishedBytes || static_cast<uint64_t>(fields.HeaderOffset) > publishedBytes - offset ||
                    sizeof(uint16_t) > publishedBytes - offset - static_cast<uint64_t>(fields.HeaderOffset))
                    return false;
                const auto blocks = AddOffset(view_.Root, fields.BlocksOffset);
                const auto slot = blocks ? AddOffset(*blocks, static_cast<int64_t>(blockIndex) * sizeof(uintptr_t))
                                         : std::nullopt;
                uintptr_t block = 0;
                if (!slot || !ReadPointer(memory_, *slot, block) || block == 0 ||
                    !memory_.IsReadable(block, sizeof(uint16_t)))
                    return false;
                const auto entry = AddOffset(block, static_cast<int64_t>(within) * fields.EntryStride);
                const auto headerAddress = entry ? AddOffset(*entry, fields.HeaderOffset) : std::nullopt;
                uint16_t header = 0;
                if (!headerAddress || !ReadExact(memory_, *headerAddress, &header, sizeof(header)))
                    return false;
                const int32_t length = static_cast<int32_t>(header >> fields.LengthShift);
                const bool wide = (header & fields.WideMask) != 0;
                const size_t width = wide ? sizeof(uint16_t) : sizeof(uint8_t);
                if (length <= 0 || length > 1024 ||
                    static_cast<uint64_t>(fields.StringOffset) > publishedBytes - offset ||
                    static_cast<uint64_t>(length) >
                        (publishedBytes - offset - static_cast<uint64_t>(fields.StringOffset)) / width)
                    return false;
                std::vector<uint8_t> text(static_cast<size_t>(length) * width);
                const auto textAddress = entry ? AddOffset(*entry, fields.StringOffset) : std::nullopt;
                if (!textAddress || !ReadExact(memory_, *textAddress, text.data(), text.size()) ||
                    !decoder_.Apply(text.data(), text.size(), static_cast<size_t>(length), wide))
                    return false;
                if (wide)
                {
                    if (!decoding::DecodeUtf16LeToUtf8(text.data(), text.size(), out) ||
                        !decoding::IsPrintableUtf8(out))
                        return false;
                }
                else
                {
                    if (!std::all_of(text.begin(), text.end(), [](uint8_t value)
                                     { return value >= 0x20 && value <= 0x7E; }))
                        return false;
                    out.assign(reinterpret_cast<const char *>(text.data()), text.size());
                }
                return true;
            }

            bool ResolveArray(uint32_t index, std::string &out) const
            {
                const NameArrayFields &fields = view_.Array;
                const uint32_t chunkIndex = index >> fields.ChunkShift;
                const uint32_t within = index & ((1u << fields.ChunkShift) - 1u);
                const int64_t chunkOffset = fields.ChunksOffset +
                                            static_cast<int64_t>(chunkIndex) * static_cast<int64_t>(sizeof(uintptr_t));
                const auto chunkSlot = AddOffset(view_.Root, chunkOffset);
                uintptr_t chunk = 0;
                if (!chunkSlot || !ReadPointer(memory_, *chunkSlot, chunk) || chunk == 0 ||
                    !memory_.IsReadable(chunk, sizeof(uintptr_t)) || memory_.IsExecutable(chunk, sizeof(uintptr_t)))
                    return false;
                const auto entrySlot = AddOffset(chunk, static_cast<int64_t>(within) * fields.SlotStride);
                uintptr_t entry = 0;
                if (!entrySlot || !ReadPointer(memory_, *entrySlot, entry) || entry == 0 ||
                    !memory_.IsReadable(entry, sizeof(uint32_t)) || memory_.IsExecutable(entry, sizeof(uint32_t)))
                    return false;
                const auto indexAddress = AddOffset(entry, fields.EntryIndexOffset);
                uint32_t entryIndex = 0;
                if (!indexAddress || !ReadExact(memory_, *indexAddress, &entryIndex, sizeof(entryIndex)) ||
                    (entryIndex >> 1) != index)
                    return false;
                const bool wide = (entryIndex & 1u) != 0;
                const size_t width = wide ? sizeof(uint16_t) : sizeof(uint8_t);
                const auto textAddress = AddOffset(entry, fields.StringOffset);
                if (!textAddress)
                    return false;
                // 按窗口读取并在本地找结尾零：逐字节读会把一次名称解析放大成上千次远程读取
                constexpr size_t kTextWindow = 64;
                std::array<uint8_t, 1024 * sizeof(uint16_t)> text{};
                size_t lengthBytes = 0;
                bool terminated = false;
                while (!terminated && lengthBytes < 1024 * width)
                {
                    const size_t want = std::min(kTextWindow * width, 1024 * width - lengthBytes);
                    const auto address = AddOffset(*textAddress, static_cast<int64_t>(lengthBytes));
                    if (!address || !ReadExact(memory_, *address, text.data() + lengthBytes, want))
                        return false;
                    for (size_t position = 0; position < want; position += width)
                    {
                        if (text[position] == 0 && (!wide || text[position + 1] == 0))
                        {
                            lengthBytes += position;
                            terminated = true;
                            break;
                        }
                        if (!wide && (text[position] < 0x20 || text[position] > 0x7E))
                            return false;
                    }
                    if (!terminated)
                        lengthBytes += want;
                }
                if (!terminated || lengthBytes == 0)
                    return false;
                if (!decoder_.Apply(text.data(), lengthBytes, lengthBytes / width, wide))
                    return false;
                if (wide)
                {
                    if (!decoding::DecodeUtf16LeToUtf8(text.data(), lengthBytes, out) ||
                        !decoding::IsPrintableUtf8(out))
                        return false;
                }
                else
                {
                    if (!std::all_of(text.begin(), text.begin() + static_cast<ptrdiff_t>(lengthBytes),
                                     [](uint8_t value)
                                     { return value >= 0x20 && value <= 0x7E; }))
                        return false;
                    out.assign(reinterpret_cast<const char *>(text.data()), lengthBytes);
                }
                return true;
            }

            const MemoryView &memory_;
            NameStoreView view_;
            NameTextCodec decoder_;
            std::unordered_map<int32_t, std::string> cache_;
        };

        struct ItemLayout
        {
            int32_t Stride = 0;
            int32_t IndexOffset = -1;

            [[nodiscard]] bool operator==(const ItemLayout &other) const = default;
        };

        struct ObjectSample
        {
            int32_t Index = 0;
            uintptr_t Address = 0;
        };

        struct ScanStats
        {
            uint64_t Tested = 0;
            uint64_t ReadFailures = 0;
            uint64_t Valid = 0;
            uint64_t Empty = 0;
            uint64_t Invalid = 0;
            uint64_t InvalidBetweenValid = 0;
            uint64_t IndexContradictions = 0;
            uint64_t InvalidSinceValid = 0;
            int32_t DerivedCount = 0;
            int32_t NonEmptyExtent = 0;
            ObjectSample Tail;
            std::array<int32_t, kChunkEvidenceCount> ChunkValid{};
            std::array<int32_t, kChunkEvidenceCount> ChunkEmpty{};
            std::array<int32_t, kChunkEvidenceCount> ChunkInvalid{};
            std::array<int32_t, kChunkEvidenceCount> ChunkLastValid{};
            std::vector<ObjectSample> Samples;
            uint64_t SampleStride = 1;

            ScanStats()
            {
                ChunkLastValid.fill(-1);
            }
        };

        void RecordInvalid(ScanStats &stats, size_t chunkIndex)
        {
            ++stats.Invalid;
            ++stats.InvalidSinceValid;
            if (chunkIndex < stats.ChunkInvalid.size())
                ++stats.ChunkInvalid[chunkIndex];
        }

        void ObserveObject(const MemoryView &memory, uintptr_t object, const ItemLayout &layout,
                           int32_t index, size_t chunkIndex, size_t maxSamples, ScanStats &stats)
        {
            if (object == 0)
            {
                ++stats.Empty;
                if (chunkIndex < stats.ChunkEmpty.size())
                    ++stats.ChunkEmpty[chunkIndex];
                return;
            }
            stats.NonEmptyExtent = std::max(stats.NonEmptyExtent, index + 1);
            int32_t reported = -1;
            bool readFailed = false;
            const auto indexAddress = AddOffset(object, layout.IndexOffset);
            bool valid = IsLikelyObject(memory, object, &readFailed) && indexAddress.has_value();
            if (valid && !ReadInt32(memory, *indexAddress, reported))
            {
                readFailed = true;
                valid = false;
            }
            if (readFailed)
                ++stats.ReadFailures;
            if (!valid || reported != index)
            {
                if (valid && reported != index)
                    ++stats.IndexContradictions;
                RecordInvalid(stats, chunkIndex);
                return;
            }
            ++stats.Valid;
            stats.InvalidBetweenValid += std::exchange(stats.InvalidSinceValid, 0);
            if (chunkIndex < stats.ChunkValid.size())
            {
                ++stats.ChunkValid[chunkIndex];
                stats.ChunkLastValid[chunkIndex] = index;
            }
            stats.DerivedCount = std::max(stats.DerivedCount, index + 1);
            stats.Tail = {index, object};
            if (maxSamples == 0)
                return;
            if (maxSamples == 1)
            {
                stats.Samples.assign(1, stats.Tail);
                return;
            }
            // 有效对象序号不受空容量影响；压缩偶数位置保持跨扫描范围的确定性覆盖。
            const uint64_t ordinal = stats.Valid - 1;
            if (ordinal % stats.SampleStride != 0)
                return;
            if (stats.Samples.size() == maxSamples)
            {
                size_t retained = 0;
                for (size_t position = 0; position < stats.Samples.size(); position += 2)
                    stats.Samples[retained++] = stats.Samples[position];
                stats.Samples.resize(retained);
                if (stats.SampleStride > UINT64_MAX / 2)
                    return;
                stats.SampleStride *= 2;
            }
            if (ordinal % stats.SampleStride == 0)
                stats.Samples.push_back(stats.Tail);
        }

        void ScanItems(const MemoryView &memory, uintptr_t storage, const ItemLayout &layout,
                       int32_t baseIndex, int32_t count, size_t chunkIndex, size_t maxSamples,
                       ScanStats &stats)
        {
            if (baseIndex < 0 || count < 0 || baseIndex > INT32_MAX - count)
            {
                ++stats.ReadFailures;
                return;
            }
            for (int32_t within = 0; within < count; ++within)
            {
                const auto item = AddOffset(storage, static_cast<int64_t>(within) * layout.Stride);
                ++stats.Tested;
                uintptr_t object = 0;
                if (!item || !ReadPointer(memory, *item, object))
                {
                    ++stats.ReadFailures;
                    RecordInvalid(stats, chunkIndex);
                    continue;
                }
                ObserveObject(memory, object, layout, baseIndex + within, chunkIndex, maxSamples, stats);
            }
        }

        bool PrefixSufficient(const ScanStats &stats)
        {
            const uint64_t nonEmpty = stats.Valid + stats.Invalid;
            return stats.Valid >= 8 && nonEmpty > 0 && stats.Valid * 20 >= nonEmpty * 19;
        }

        std::optional<ScanStats> ValidateLayout(const MemoryView &memory, uintptr_t storage,
                                                const ItemLayout &layout, int32_t baseIndex,
                                                size_t sampleCount)
        {
            ScanStats stats;
            ScanItems(memory, storage, layout, baseIndex, static_cast<int32_t>(sampleCount), 0,
                      sampleCount, stats);
            if (!PrefixSufficient(stats))
                return std::nullopt;
            return stats;
        }

        std::vector<ItemLayout> RecoverLayouts(const MemoryView &memory, uintptr_t storage,
                                               size_t sampleCount)
        {
            std::vector<ItemLayout> layouts;
            if (sampleCount == 0 || sampleCount > static_cast<size_t>(INT32_MAX) || sampleCount - 1 > (std::numeric_limits<size_t>::max() - sizeof(uintptr_t)) / 64)
                return layouts;
            std::vector<uint8_t> prefix((sampleCount - 1) * 64 + sizeof(uintptr_t));
            const bool prefixReadable = memory.IsReadable(storage, prefix.size()) &&
                                        memory.ReadBytes(storage, prefix.data(), prefix.size()).Ok();
            for (int32_t stride = 8; stride <= 64; stride += 4)
            {
                std::vector<ObjectSample> possible;
                possible.reserve(sampleCount);
                for (size_t index = 0; index < sampleCount; ++index)
                {
                    const auto item = AddOffset(storage, static_cast<int64_t>(index) * stride);
                    if (!item)
                        break;
                    uintptr_t object = 0;
                    bool read = false;
                    if (prefixReadable)
                    {
                        std::memcpy(&object, prefix.data() + index * static_cast<size_t>(stride), sizeof(object));
                        read = true;
                    }
                    else
                        read = ReadPointer(memory, *item, object);
                    if (read && object != 0 && memory.IsReadable(object, sizeof(uintptr_t)))
                        possible.push_back({static_cast<int32_t>(index), object});
                }
                if (possible.size() < 8)
                    continue;
                std::vector<ObjectSample> live;
                live.reserve(possible.size());
                for (const ObjectSample &candidate : possible)
                {
                    if (IsLikelyObject(memory, candidate.Address))
                        live.push_back(candidate);
                }
                if (live.size() < 8)
                    continue;
                for (int32_t indexOffset = 0; indexOffset <= 0x80; indexOffset += 4)
                {
                    bool firstTwoMatch = true;
                    for (size_t index = 0; index < std::min<size_t>(2, live.size()); ++index)
                    {
                        const auto address = AddOffset(live[index].Address, indexOffset);
                        int32_t reported = -1;
                        if (!address || !ReadInt32(memory, *address, reported) ||
                            reported != live[index].Index)
                        {
                            firstTwoMatch = false;
                            break;
                        }
                    }
                    if (!firstTwoMatch)
                        continue;
                    uint64_t valid = 0;
                    for (const ObjectSample &sample : live)
                    {
                        const auto address = AddOffset(sample.Address, indexOffset);
                        int32_t reported = -1;
                        if (address && ReadInt32(memory, *address, reported) && reported == sample.Index)
                            ++valid;
                    }
                    if (valid >= 8 && valid * 20 >= live.size() * 19)
                        layouts.push_back({stride, indexOffset});
                }
            }
            return layouts;
        }

        struct StoreObservation
        {
            uintptr_t Root = 0;
            bool Fixed = false;
            ItemLayout Layout;
            std::vector<uintptr_t> Chunks;
            std::vector<uintptr_t> References;
            ScanStats Prefix;
            bool ProbeLimitReached = false;
            bool ProbeReadIncomplete = false;
        };

        enum class StoreProbeRejection
        {
            None,
            NoStorage,
            LayoutUnresolved,
            PrefixFailed,
        };

        std::optional<StoreObservation> ProbeChunkStore(const MemoryView &memory, uintptr_t root,
                                                        const std::vector<uintptr_t> &references,
                                                        size_t sampleCount, size_t maxChunkPointers,
                                                        StoreProbeRejection &rejection)
        {
            StoreObservation store;
            store.Root = root;
            store.References = references;
            for (int32_t chunkIndex = 0; static_cast<size_t>(chunkIndex) < maxChunkPointers; ++chunkIndex)
            {
                const auto slot = AddOffset(root, static_cast<int64_t>(chunkIndex) * sizeof(uintptr_t));
                uintptr_t chunk = 0;
                if (!slot || !ReadPointer(memory, *slot, chunk))
                {
                    store.ProbeReadIncomplete = true;
                    if (store.Chunks.empty())
                        rejection = StoreProbeRejection::NoStorage;
                    break;
                }
                if (chunk == 0 || (chunk & (sizeof(uintptr_t) - 1)) != 0 ||
                    !memory.IsReadable(chunk, sizeof(uintptr_t)) || memory.IsExecutable(chunk, sizeof(uintptr_t)) ||
                    std::find(store.Chunks.begin(), store.Chunks.end(), chunk) != store.Chunks.end())
                {
                    if (store.Chunks.empty())
                        rejection = StoreProbeRejection::NoStorage;
                    break;
                }
                if (store.Chunks.empty())
                {
                    const auto layouts = RecoverLayouts(memory, chunk, sampleCount);
                    if (layouts.size() != 1)
                    {
                        rejection = StoreProbeRejection::LayoutUnresolved;
                        return std::nullopt;
                    }
                    store.Layout = layouts.front();
                    const auto prefix = ValidateLayout(memory, chunk, store.Layout, 0, sampleCount);
                    if (!prefix)
                    {
                        rejection = StoreProbeRejection::PrefixFailed;
                        return std::nullopt;
                    }
                    store.Prefix = *prefix;
                }
                store.Chunks.push_back(chunk);
            }
            if (store.Chunks.empty())
                return std::nullopt;
            store.ProbeLimitReached = store.Chunks.size() == maxChunkPointers;
            return store;
        }

        std::optional<StoreObservation> ProbeFixedStore(const MemoryView &memory, uintptr_t root,
                                                        const std::vector<uintptr_t> &references,
                                                        size_t sampleCount,
                                                        StoreProbeRejection &rejection)
        {
            const auto layouts = RecoverLayouts(memory, root, sampleCount);
            if (layouts.size() != 1)
            {
                rejection = StoreProbeRejection::LayoutUnresolved;
                return std::nullopt;
            }
            StoreObservation store;
            store.Root = root;
            store.Fixed = true;
            store.Layout = layouts.front();
            store.Chunks = {root};
            store.References = references;
            const auto prefix = ValidateLayout(memory, root, store.Layout, 0, sampleCount);
            if (!prefix)
            {
                rejection = StoreProbeRejection::PrefixFailed;
                return std::nullopt;
            }
            store.Prefix = *prefix;
            return store;
        }

        struct HeaderCandidate
        {
            uintptr_t Root = 0;
            uintptr_t ObjectsAddress = 0;
            uintptr_t CountAddress = 0;
            uintptr_t MaxChunksAddress = 0;
            uintptr_t NumChunksAddress = 0;
            uintptr_t MaxElementsAddress = 0;
            int32_t ObjectsOffset = -1;
            int32_t CountOffset = -1;
            int32_t MaxChunksOffset = -1;
            int32_t NumChunksOffset = -1;
            int32_t MaxElementsOffset = -1;
            int32_t Count = 0;
            int32_t MaxChunks = 0;
            int32_t NumChunks = 0;
            int32_t MaxElements = 0;
            int32_t ElementsPerChunk = -1;
            // UE 源码族关系用于提供字段 Role 信息，候选项仍须通过对象存储布局和实时读取结果加以验证
            bool SourceFamily = false;

            [[nodiscard]] bool HasSourceFamilyOrder(bool fixed) const
            {
                const uintptr_t pointerSize = sizeof(uintptr_t);
                if (fixed)
                    return MaxElementsAddress >= ObjectsAddress && CountAddress >= MaxElementsAddress &&
                           MaxElementsAddress - ObjectsAddress == pointerSize &&
                           CountAddress - MaxElementsAddress == sizeof(int32_t);
                return MaxElementsAddress >= ObjectsAddress && CountAddress >= MaxElementsAddress &&
                       MaxChunksAddress >= CountAddress && NumChunksAddress >= MaxChunksAddress &&
                       MaxElementsAddress - ObjectsAddress == pointerSize * 2 &&
                       CountAddress - MaxElementsAddress == sizeof(int32_t) &&
                       MaxChunksAddress - CountAddress == sizeof(int32_t) &&
                       NumChunksAddress - MaxChunksAddress == sizeof(int32_t);
            }
        };

        using HeaderIdentityKey = std::tuple<uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t>;

        HeaderIdentityKey HeaderKey(const HeaderCandidate &header)
        {
            return {header.ObjectsAddress, header.CountAddress, header.MaxElementsAddress,
                    header.MaxChunksAddress, header.NumChunksAddress};
        }

        struct HeaderWindowSnapshot
        {
            uintptr_t Root = 0;
            uintptr_t ObjectsAddress = 0;
            int32_t ObjectsOffset = 0;
            int32_t ValidBytes = 0;
            std::array<int32_t, kHeaderWindow / 4> Values{};
        };

        std::vector<HeaderWindowSnapshot> CaptureHeaderWindows(const MemoryView &memory,
                                                               const StoreObservation &store,
                                                               size_t limit, uint64_t &used,
                                                               bool &complete, bool &limitReached)
        {
            std::vector<HeaderWindowSnapshot> windows;
            for (const uintptr_t reference : store.References)
            {
                for (int32_t objectsOffset = 0; objectsOffset <= 64; objectsOffset += 4)
                {
                    if (reference < static_cast<uintptr_t>(objectsOffset))
                        continue;
                    const uintptr_t base = reference - static_cast<uintptr_t>(objectsOffset);
                    if ((base & 3u) != 0)
                        continue;
                    int32_t validBytes = kHeaderWindow;
                    while (validBytes > 0 &&
                           (static_cast<uintptr_t>(validBytes - 1) > UINTPTR_MAX - base ||
                            !memory.IsReadable(base, static_cast<size_t>(validBytes))))
                        validBytes -= static_cast<int32_t>(sizeof(int32_t));
                    if (validBytes < objectsOffset + static_cast<int32_t>(sizeof(uintptr_t)))
                        continue;
                    if (used >= limit)
                    {
                        complete = false;
                        limitReached = true;
                        return windows;
                    }
                    ++used;
                    HeaderWindowSnapshot window;
                    window.Root = base;
                    window.ObjectsAddress = reference;
                    window.ObjectsOffset = objectsOffset;
                    window.ValidBytes = validBytes;
                    if (!ReadExact(memory, base, window.Values.data(), static_cast<size_t>(validBytes)))
                    {
                        complete = false;
                        continue;
                    }
                    windows.push_back(std::move(window));
                }
            }
            return windows;
        }

        int32_t DeriveElementsPerChunk(int32_t maxElements, int32_t maxChunks)
        {
            if (maxChunks <= 0 || maxElements % maxChunks != 0)
                return -1;
            const int32_t elementsPerChunk = maxElements / maxChunks;
            return elementsPerChunk > 0 ? elementsPerChunk : -1;
        }

        template <typename Visitor>
        bool EnumerateHeaders(const StoreObservation &store, const std::vector<HeaderWindowSnapshot> &windows,
                              uint64_t &remainingSteps, bool &stepBudgetExhausted, size_t maxCandidates,
                              bool &candidateLimitReached, bool sourceFamilyOnly, Visitor &&visit)
        {
            std::set<HeaderIdentityKey> seenHeaders;
            const auto visitUnique = [&](const HeaderCandidate &candidate)
            {
                if (!seenHeaders.insert(HeaderKey(candidate)).second)
                    return true;
                if (seenHeaders.size() > maxCandidates)
                {
                    candidateLimitReached = true;
                    return false;
                }
                return visit(candidate);
            };
            for (const HeaderWindowSnapshot &window : windows)
            {
                const uintptr_t reference = window.ObjectsAddress;
                const uintptr_t base = window.Root;
                const int32_t objectsOffset = window.ObjectsOffset;
                const auto &values = window.Values;
                const int32_t fieldLimit = window.ValidBytes - static_cast<int32_t>(sizeof(int32_t));
                const int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
                if (store.Fixed)
                {
                    const int32_t expectedCapacity = objectsOffset + pointerSize;
                    const int32_t capacityLimit = sourceFamilyOnly ? std::min(fieldLimit, expectedCapacity) : fieldLimit;
                    for (int32_t maxElementsOffset = sourceFamilyOnly ? expectedCapacity : 0;
                         maxElementsOffset <= capacityLimit; maxElementsOffset += 4)
                    {
                        if (remainingSteps == 0)
                        {
                            stepBudgetExhausted = true;
                            return false;
                        }
                        --remainingSteps;
                        const int32_t maxElements = values[maxElementsOffset / 4];
                        if (maxElements <= 0 || maxElements > kMaxElements ||
                            Overlaps(maxElementsOffset, 4, objectsOffset, pointerSize))
                            continue;
                        const int32_t expectedCount = expectedCapacity + 4;
                        const int32_t countLimit = sourceFamilyOnly ? std::min(fieldLimit, expectedCount) : fieldLimit;
                        for (int32_t countOffset = sourceFamilyOnly ? expectedCount : 0;
                             countOffset <= countLimit; countOffset += 4)
                        {
                            if (remainingSteps == 0)
                            {
                                stepBudgetExhausted = true;
                                return false;
                            }
                            --remainingSteps;
                            const int32_t count = values[countOffset / 4];
                            if (count <= 0 || count > maxElements ||
                                static_cast<uint64_t>(count) < store.Prefix.Tested ||
                                countOffset == maxElementsOffset ||
                                Overlaps(countOffset, 4, objectsOffset, pointerSize))
                                continue;
                            HeaderCandidate candidate;
                            candidate.Root = base;
                            candidate.ObjectsAddress = reference;
                            candidate.CountAddress = base + static_cast<uintptr_t>(countOffset);
                            candidate.MaxElementsAddress = base + static_cast<uintptr_t>(maxElementsOffset);
                            candidate.ObjectsOffset = objectsOffset;
                            candidate.CountOffset = countOffset;
                            candidate.MaxElementsOffset = maxElementsOffset;
                            candidate.Count = count;
                            candidate.MaxElements = maxElements;
                            candidate.SourceFamily = candidate.HasSourceFamilyOrder(true);
                            if (candidate.SourceFamily != sourceFamilyOnly)
                                continue;
                            if (base == std::min({candidate.ObjectsAddress, candidate.CountAddress,
                                                  candidate.MaxElementsAddress}) &&
                                !visitUnique(candidate))
                                return false;
                        }
                    }
                    continue;
                }
                const int32_t expectedCapacity = objectsOffset + pointerSize * 2;
                const int32_t expectedCount = expectedCapacity + 4;
                const int32_t expectedMaxChunks = expectedCount + 4;
                const int32_t expectedNumChunks = expectedMaxChunks + 4;
                const int32_t numChunksLimit = sourceFamilyOnly ? std::min(fieldLimit, expectedNumChunks) : fieldLimit;
                for (int32_t numChunksOffset = sourceFamilyOnly ? expectedNumChunks : 0;
                     numChunksOffset <= numChunksLimit; numChunksOffset += 4)
                {
                    if (remainingSteps == 0)
                    {
                        stepBudgetExhausted = true;
                        return false;
                    }
                    --remainingSteps;
                    const int32_t numChunks = values[numChunksOffset / 4];
                    const int32_t observedChunks = static_cast<int32_t>(store.Chunks.size());
                    if (numChunks <= 0 || (numChunks > observedChunks &&
                                           !store.ProbeLimitReached && !store.ProbeReadIncomplete))
                        continue;
                    const int32_t maxChunksLimit = sourceFamilyOnly ? std::min(fieldLimit, expectedMaxChunks) : fieldLimit;
                    for (int32_t maxChunksOffset = sourceFamilyOnly ? expectedMaxChunks : 0;
                         maxChunksOffset <= maxChunksLimit; maxChunksOffset += 4)
                    {
                        if (remainingSteps == 0)
                        {
                            stepBudgetExhausted = true;
                            return false;
                        }
                        --remainingSteps;
                        const int32_t maxChunks = values[maxChunksOffset / 4];
                        if (maxChunks < numChunks)
                            continue;
                        const int32_t capacityLimit = sourceFamilyOnly ? std::min(fieldLimit, expectedCapacity) : fieldLimit;
                        for (int32_t maxElementsOffset = sourceFamilyOnly ? expectedCapacity : 0;
                             maxElementsOffset <= capacityLimit; maxElementsOffset += 4)
                        {
                            if (remainingSteps == 0)
                            {
                                stepBudgetExhausted = true;
                                return false;
                            }
                            --remainingSteps;
                            const int32_t maxElements = values[maxElementsOffset / 4];
                            if (maxElements <= 0 || maxElements > kMaxElements)
                                continue;
                            const int32_t elementsPerChunk = DeriveElementsPerChunk(maxElements, maxChunks);
                            if (elementsPerChunk < 0)
                                continue;
                            const int32_t countLimit = sourceFamilyOnly ? std::min(fieldLimit, expectedCount) : fieldLimit;
                            for (int32_t countOffset = sourceFamilyOnly ? expectedCount : 0;
                                 countOffset <= countLimit; countOffset += 4)
                            {
                                if (remainingSteps == 0)
                                {
                                    stepBudgetExhausted = true;
                                    return false;
                                }
                                --remainingSteps;
                                const int32_t count = values[countOffset / 4];
                                if (count <= 0 || count > maxElements ||
                                    static_cast<int64_t>(count) > static_cast<int64_t>(numChunks) * elementsPerChunk)
                                    continue;
                                const std::array<int32_t, 4> offsets = {
                                    countOffset, maxChunksOffset, numChunksOffset, maxElementsOffset};
                                bool distinct = true;
                                for (size_t index = 0; index < offsets.size() && distinct; ++index)
                                {
                                    if (Overlaps(offsets[index], 4, objectsOffset,
                                                 static_cast<int32_t>(sizeof(uintptr_t))))
                                        distinct = false;
                                    for (size_t other = index + 1; other < offsets.size(); ++other)
                                        distinct = distinct && offsets[index] != offsets[other];
                                }
                                if (!distinct)
                                    continue;
                                HeaderCandidate candidate;
                                candidate.Root = base;
                                candidate.ObjectsAddress = reference;
                                candidate.CountAddress = base + countOffset;
                                candidate.MaxChunksAddress = base + maxChunksOffset;
                                candidate.NumChunksAddress = base + numChunksOffset;
                                candidate.MaxElementsAddress = base + maxElementsOffset;
                                candidate.ObjectsOffset = objectsOffset;
                                candidate.CountOffset = countOffset;
                                candidate.MaxChunksOffset = maxChunksOffset;
                                candidate.NumChunksOffset = numChunksOffset;
                                candidate.MaxElementsOffset = maxElementsOffset;
                                candidate.Count = count;
                                candidate.MaxChunks = maxChunks;
                                candidate.NumChunks = numChunks;
                                candidate.MaxElements = maxElements;
                                candidate.ElementsPerChunk = elementsPerChunk;
                                candidate.SourceFamily = candidate.HasSourceFamilyOrder(false);
                                if (candidate.SourceFamily != sourceFamilyOnly)
                                    continue;
                                if (numChunks > observedChunks)
                                {
                                    candidateLimitReached = true;
                                    return false;
                                }
                                const uint64_t chunkBytes = static_cast<uint64_t>(elementsPerChunk) * store.Layout.Stride;
                                std::map<uintptr_t, uintptr_t> spans;
                                bool disjoint = true;
                                for (int32_t index = 0; index < numChunks; ++index)
                                {
                                    const uintptr_t chunk = store.Chunks[static_cast<size_t>(index)];
                                    const auto end = AddOffset(chunk, static_cast<int64_t>(chunkBytes));
                                    if (!end)
                                    {
                                        disjoint = false;
                                        break;
                                    }
                                    const auto next = spans.lower_bound(chunk);
                                    if ((next != spans.end() && *end > next->first) ||
                                        (next != spans.begin() && std::prev(next)->second > chunk))
                                    {
                                        disjoint = false;
                                        break;
                                    }
                                    spans.emplace(chunk, *end);
                                }
                                if (!disjoint)
                                    continue;
                                if (base == std::min({candidate.ObjectsAddress, candidate.CountAddress,
                                                      candidate.MaxElementsAddress, candidate.MaxChunksAddress,
                                                      candidate.NumChunksAddress}) &&
                                    !visitUnique(candidate))
                                    return false;
                            }
                        }
                    }
                }
            }
            return true;
        }

        struct StorageMappingKey
        {
            ItemLayout Layout;
            std::vector<uintptr_t> Chunks;
            int32_t ElementsPerChunk = 0;

            [[nodiscard]] bool operator<(const StorageMappingKey &other) const
            {
                if (Layout.Stride != other.Layout.Stride)
                    return Layout.Stride < other.Layout.Stride;
                if (Layout.IndexOffset != other.Layout.IndexOffset)
                    return Layout.IndexOffset < other.Layout.IndexOffset;
                if (Chunks != other.Chunks)
                    return Chunks < other.Chunks;
                return ElementsPerChunk < other.ElementsPerChunk;
            }
        };

        StorageMappingKey MappingKey(const StoreObservation &store, const HeaderCandidate &header)
        {
            const size_t count = store.Fixed ? 1 : static_cast<size_t>(header.NumChunks);
            return {store.Layout, {store.Chunks.begin(), store.Chunks.begin() + static_cast<ptrdiff_t>(count)}, count > 1 ? header.ElementsPerChunk : 0};
        }

        struct FullScanOutcome
        {
            ScanStats Stats;
            int32_t PlannedCapacity = 0;
            uint64_t Generation = 0;
            uint64_t RequestedBytes = 0;
            uint64_t ObjectChecks = 0;
            bool BudgetLimited = false;
            bool ReadLimited = false;
            bool Passed = false;
            ObjectHeaderOutcome TailWitness = ObjectHeaderOutcome::NotEvaluated;

            [[nodiscard]] bool HasConsistentEvidence() const
            {
                return TailWitness != ObjectHeaderOutcome::BoundaryChanged &&
                       Stats.ReadFailures == 0 && Stats.IndexContradictions == 0 &&
                       Stats.Valid >= 8 && Stats.InvalidBetweenValid <= Stats.Valid &&
                       Stats.DerivedCount > 0;
            }

            [[nodiscard]] bool Complete() const
            {
                return !BudgetLimited && !ReadLimited && Stats.ReadFailures == 0 &&
                       Stats.Tested == static_cast<uint64_t>(PlannedCapacity);
            }
        };

        // 与 ScanFullMapping 门禁同源的单因枚举，多因并存时并列输出，仅用于诊断
        std::string GateFailureReason(const ScanStats &stats)
        {
            std::string reason;
            const auto append = [&](const char *part)
            {
                if (!reason.empty())
                    reason += "+";
                reason += part;
            };
            if (stats.ReadFailures != 0)
                append("evidence-read-failed");
            if (stats.Valid < 8)
                append("insufficient-valid");
            if (stats.InvalidBetweenValid > stats.Valid)
                append("invalid-ratio");
            if (stats.IndexContradictions != 0)
                append("element-index-contradicted");
            if (stats.DerivedCount <= 0)
                append("no-derived");
            return reason;
        }

        FullScanOutcome ScanFullMapping(const MemoryView &memory, const StorageMappingKey &mapping,
                                        int32_t capacity, size_t maxSamples, uint64_t &remainingBytes,
                                        uint64_t &remainingObjectChecks)
        {
            FullScanOutcome outcome;
            outcome.PlannedCapacity = capacity;
            outcome.Generation = memory.AddressSpaceGeneration();
            std::array<uint8_t, kReadChunkBytes> buffer{};
            int32_t remaining = capacity;
            const size_t stride = static_cast<size_t>(mapping.Layout.Stride);
            for (size_t chunkIndex = 0; chunkIndex < mapping.Chunks.size() && remaining > 0; ++chunkIndex)
            {
                const int32_t wanted = mapping.Chunks.size() == 1
                                           ? remaining
                                           : std::min(mapping.ElementsPerChunk, remaining);
                const int32_t baseIndex = mapping.Chunks.size() == 1
                                              ? 0
                                              : static_cast<int32_t>(chunkIndex) * mapping.ElementsPerChunk;
                for (int32_t within = 0; within < wanted;)
                {
                    const size_t count = std::min<size_t>(static_cast<size_t>(wanted - within), buffer.size() / stride);
                    const size_t bytes = count * stride;
                    if (bytes > remainingBytes)
                    {
                        outcome.BudgetLimited = true;
                        break;
                    }
                    const auto address = AddOffset(mapping.Chunks[chunkIndex], static_cast<int64_t>(within) * mapping.Layout.Stride);
                    if (!address || bytes > UINTPTR_MAX - *address)
                    {
                        outcome.ReadLimited = true;
                        ++outcome.Stats.ReadFailures;
                        break;
                    }
                    remainingBytes -= bytes;
                    outcome.RequestedBytes += bytes;
                    if (!ReadExact(memory, *address, buffer.data(), bytes))
                    {
                        outcome.ReadLimited = true;
                        ++outcome.Stats.ReadFailures;
                        break;
                    }
                    for (size_t item = 0; item < count; ++item)
                    {
                        uintptr_t object = 0;
                        std::memcpy(&object, buffer.data() + item * stride, sizeof(object));
                        if (object != 0)
                        {
                            if (remainingObjectChecks == 0)
                            {
                                outcome.BudgetLimited = true;
                                break;
                            }
                            --remainingObjectChecks;
                            ++outcome.ObjectChecks;
                        }
                        ++outcome.Stats.Tested;
                        ObserveObject(memory, object, mapping.Layout,
                                      baseIndex + within + static_cast<int32_t>(item), chunkIndex,
                                      maxSamples, outcome.Stats);
                        if (outcome.Stats.ReadFailures != 0)
                        {
                            outcome.ReadLimited = true;
                            break;
                        }
                    }
                    if (outcome.BudgetLimited || outcome.ReadLimited)
                        break;
                    within += static_cast<int32_t>(count);
                    remaining -= static_cast<int32_t>(count);
                }
                if (outcome.BudgetLimited || outcome.ReadLimited)
                    break;
            }
            if (memory.AddressSpaceGeneration() != outcome.Generation)
                outcome.ReadLimited = true;
            outcome.Passed = outcome.Complete() && outcome.HasConsistentEvidence();
            return outcome;
        }

        ObjectHeaderOutcome CheckTailWitness(const MemoryView &memory, const StorageMappingKey &mapping,
                                             const FullScanOutcome &scan)
        {
            if (scan.Stats.DerivedCount <= 0 || memory.AddressSpaceGeneration() != scan.Generation)
                return ObjectHeaderOutcome::ReadIncomplete;
            const ObjectSample &tail = scan.Stats.Tail;
            const size_t chunkIndex = mapping.Chunks.size() == 1
                                          ? 0
                                          : static_cast<size_t>(tail.Index / mapping.ElementsPerChunk);
            const int32_t within = mapping.Chunks.size() == 1 ? tail.Index : tail.Index % mapping.ElementsPerChunk;
            if (chunkIndex >= mapping.Chunks.size())
                return ObjectHeaderOutcome::BoundaryChanged;
            const auto item = AddOffset(mapping.Chunks[chunkIndex], static_cast<int64_t>(within) * mapping.Layout.Stride);
            const auto indexAddress = AddOffset(tail.Address, mapping.Layout.IndexOffset);
            uintptr_t object = 0;
            uintptr_t vtable = 0;
            uintptr_t function = 0;
            int32_t index = -1;
            if (!item || !indexAddress ||
                !memory.ReadFreshBytes(*item, &object, sizeof(object)).Ok() ||
                !memory.ReadFreshBytes(*indexAddress, &index, sizeof(index)).Ok() ||
                !memory.ReadFreshBytes(tail.Address, &vtable, sizeof(vtable)).Ok())
                return ObjectHeaderOutcome::ReadIncomplete;
            if (object != tail.Address || index != tail.Index || vtable == 0 ||
                !memory.IsReadable(vtable, sizeof(uintptr_t)))
                return ObjectHeaderOutcome::BoundaryChanged;
            if (!memory.ReadFreshBytes(vtable, &function, sizeof(function)).Ok())
                return ObjectHeaderOutcome::ReadIncomplete;
            if (function == 0 || !memory.IsExecutable(function, sizeof(uintptr_t)) ||
                memory.AddressSpaceGeneration() != scan.Generation)
                return ObjectHeaderOutcome::BoundaryChanged;
            return ObjectHeaderOutcome::Validated;
        }

        ObjectHeaderOutcome CheckHeaderSnapshot(const MemoryView &memory, const StoreObservation &store,
                                                const HeaderCandidate &header, int32_t &countAtGate)
        {
            uintptr_t storage = 0;
            int32_t capacity = 0;
            if (!memory.ReadFreshBytes(header.CountAddress, &countAtGate, sizeof(countAtGate)).Ok())
            {
                countAtGate = -1;
                return ObjectHeaderOutcome::CountUnreadable;
            }
            if (!memory.ReadFreshBytes(header.ObjectsAddress, &storage, sizeof(storage)).Ok() ||
                !memory.ReadFreshBytes(header.MaxElementsAddress, &capacity, sizeof(capacity)).Ok())
                return ObjectHeaderOutcome::ReadIncomplete;
            if (storage != store.Root || countAtGate != header.Count || capacity != header.MaxElements ||
                countAtGate <= 0 || countAtGate > capacity)
                return ObjectHeaderOutcome::BoundaryChanged;
            if (!store.Fixed)
            {
                int32_t chunks = 0;
                int32_t maxChunks = 0;
                if (!memory.ReadFreshBytes(header.NumChunksAddress, &chunks, sizeof(chunks)).Ok() ||
                    !memory.ReadFreshBytes(header.MaxChunksAddress, &maxChunks, sizeof(maxChunks)).Ok())
                    return ObjectHeaderOutcome::ReadIncomplete;
                if (chunks != header.NumChunks || maxChunks != header.MaxChunks)
                    return ObjectHeaderOutcome::BoundaryChanged;
                if (chunks <= 0 || chunks > maxChunks || header.ElementsPerChunk <= 0 ||
                    static_cast<int64_t>(maxChunks) * header.ElementsPerChunk != capacity ||
                    static_cast<int64_t>(chunks) * header.ElementsPerChunk < countAtGate)
                    return ObjectHeaderOutcome::CapacityContradicted;
                for (size_t index = 0; index < static_cast<size_t>(header.NumChunks); ++index)
                {
                    const auto slot = AddOffset(storage, static_cast<int64_t>(index) * sizeof(uintptr_t));
                    uintptr_t chunk = 0;
                    if (!slot || !memory.ReadFreshBytes(*slot, &chunk, sizeof(chunk)).Ok())
                        return ObjectHeaderOutcome::ReadIncomplete;
                    if (chunk != store.Chunks[index])
                        return ObjectHeaderOutcome::BoundaryChanged;
                }
            }
            return ObjectHeaderOutcome::Validated;
        }

        struct OffsetStat
        {
            int32_t Offset = -1;
            uint32_t Primary = 0;
            uint32_t Secondary = 0;
            uint32_t Hits = 0;
            uint32_t Tertiary = 0;
            uint32_t Quaternary = 0;
        };

        struct OffsetSelection
        {
            bool Found = false;
            bool Ambiguous = false;
            OffsetStat Value;
        };

        OffsetSelection SelectOffset(std::vector<OffsetStat> stats, uint32_t minimumHits,
                                     bool requirePositivePrimary = true)
        {
            OffsetSelection selection;
            stats.erase(std::remove_if(stats.begin(), stats.end(), [&](const OffsetStat &stat)
                                       { return stat.Hits < minimumHits ||
                                                (requirePositivePrimary && stat.Primary == 0); }),
                        stats.end());
            if (stats.empty())
                return selection;
            const auto better = [](const OffsetStat &left, const OffsetStat &right)
            {
                if (left.Primary != right.Primary)
                    return left.Primary > right.Primary;
                if (left.Secondary != right.Secondary)
                    return left.Secondary > right.Secondary;
                return left.Offset < right.Offset;
            };
            std::sort(stats.begin(), stats.end(), better);
            const auto sameEvidence = [](const OffsetStat &left, const OffsetStat &right)
            { return left.Primary == right.Primary && left.Secondary == right.Secondary; };
            selection.Found = true;
            selection.Ambiguous = stats.size() > 1 && sameEvidence(stats[0], stats[1]);
            selection.Value = stats.front();
            return selection;
        }

        class ObjectFieldProbe
        {
        public:
            using Snapshot = std::map<std::pair<uintptr_t, size_t>, uint64_t>;

            ObjectFieldProbe(const MemoryView &memory, size_t maxReads)
                : memory_(memory), maxReads_(maxReads), generation_(memory.AddressSpaceGeneration()) {}

            bool Read(std::optional<uintptr_t> address, void *value, size_t size)
            {
                if (!address || !value || size == 0 || size > sizeof(uint64_t) || !memory_.IsReadable(*address, size))
                {
                    ++failures_;
                    return false;
                }
                const auto key = std::make_pair(*address, size);
                const auto found = values_.find(key);
                if (found != values_.end())
                {
                    std::memcpy(value, &found->second, size);
                    return true;
                }
                const auto cached = cache_.find(key);
                if (cached != cache_.end())
                {
                    values_.emplace(key, cached->second);
                    std::memcpy(value, &cached->second, size);
                    return true;
                }
                // 每个保留的读值都需要一次 fresh 复读，采集阶段至多使用一半预算
                if (reads_ >= maxReads_ / 2)
                {
                    collectionLimitReached_ = true;
                    return false;
                }
                uint64_t raw = 0;
                ++reads_;
                if (!memory_.ReadBytes(*address, &raw, size).Ok())
                {
                    ++failures_;
                    return false;
                }
                values_.emplace(key, raw);
                cache_.emplace(key, raw);
                std::memcpy(value, &raw, size);
                return true;
            }

            void BeginCandidate()
            {
                values_.clear();
                candidateFailureStart_ = failures_;
            }

            [[nodiscard]] Snapshot CurrentSnapshot() const { return values_; }

            void MergeSnapshot(Snapshot &destination, const Snapshot &source)
            {
                for (const auto &[key, value] : source)
                {
                    const auto [at, inserted] = destination.emplace(key, value);
                    if (!inserted && at->second != value)
                        ++changes_;
                }
            }

            bool Validate(const Snapshot &snapshot)
            {
                const uint32_t failuresBefore = failures_;
                for (const auto &[key, expected] : snapshot)
                {
                    if (reads_ >= maxReads_)
                    {
                        budgetExhausted_ = true;
                        break;
                    }
                    uint64_t actual = 0;
                    ++reads_;
                    if (!memory_.ReadFreshBytes(key.first, &actual, key.second).Ok())
                        ++failures_;
                    else if (actual != expected)
                        ++changes_;
                }
                if (memory_.AddressSpaceGeneration() != generation_)
                    ++changes_;
                return !snapshot.empty() && !budgetExhausted_ && !collectionLimitReached_ &&
                       failures_ == failuresBefore && changes_ == 0;
            }

            [[nodiscard]] size_t Reads() const { return reads_; }
            [[nodiscard]] uint32_t CandidateFailures() const { return failures_ - candidateFailureStart_; }
            [[nodiscard]] uint32_t Failures() const { return failures_; }
            [[nodiscard]] uint32_t Changes() const { return changes_; }
            [[nodiscard]] bool BudgetExhausted() const { return budgetExhausted_ || collectionLimitReached_; }

        private:
            const MemoryView &memory_;
            size_t maxReads_;
            uint64_t generation_;
            size_t reads_ = 0;
            std::map<std::pair<uintptr_t, size_t>, uint64_t> values_;
            std::map<std::pair<uintptr_t, size_t>, uint64_t> cache_;
            uint32_t failures_ = 0;
            uint32_t candidateFailureStart_ = 0;
            uint32_t changes_ = 0;
            bool budgetExhausted_ = false;
            bool collectionLimitReached_ = false;
        };

        struct ProvisionalPoolName
        {
            std::string Text;
            uintptr_t Entry = 0;
            uint32_t Block = 0;
            bool Wide = false;
        };

        enum class ProvisionalPoolResolveFailure : uint8_t
        {
            None,
            BlockOrPublishedBoundary,
            BlockPointer,
            EntryAddress,
            HeaderRead,
            ZeroLengthEntry,
            EntryBounds,
            TextAddress,
            TextReadOrDecode,
            WideTextValidation,
            NarrowTextValidation,
        };

        // provisional reader 只读取观察快照中的块，并按候选 ID 解码单个实际条目
        class ProvisionalPoolReader
        {
        public:
            ProvisionalPoolReader(const MemoryView &memory, const NameValidation &validation,
                                  NamePoolFields fields, NameTextCodec decoder)
                : memory_(memory), validation_(validation), fields_(fields), decoder_(decoder)
            {
            }

            bool Resolve(int32_t rawIndex, ProvisionalPoolName &out, bool fresh = false,
                         ProvisionalPoolResolveFailure *failure = nullptr)
            {
                if (failure)
                    *failure = ProvisionalPoolResolveFailure::None;
                if (rawIndex < 0)
                    return false;
                const uint32_t stable = static_cast<uint32_t>(rawIndex);
                if (!fresh)
                {
                    const auto cached = cache_.find(stable);
                    if (cached != cache_.end())
                    {
                        if (failure)
                            *failure = cached->second.Failure;
                        if (!cached->second.Name)
                            return false;
                        out = *cached->second.Name;
                        return true;
                    }
                }

                ProvisionalPoolName decoded;
                const uint32_t blockIndex = stable >> fields_.BlocksBit;
                const uint32_t within = stable & ((uint32_t{1} << fields_.BlocksBit) - 1u);
                const auto &observation = *validation_.ProvisionalPool;
                if (!observation.BoundaryReadable || blockIndex >= observation.Blocks.size() ||
                    blockIndex > observation.CurrentBlock)
                    return Remember(stable, std::nullopt, out, fresh,
                                    ProvisionalPoolResolveFailure::BlockOrPublishedBoundary, failure);

                const auto slot = AddOffset(validation_.BlocksAddress,
                                            static_cast<int64_t>(blockIndex) * sizeof(uintptr_t));
                uintptr_t block = 0;
                if (!slot || !Read(*slot, &block, sizeof(block), fresh) ||
                    block == 0 || block != observation.Blocks[blockIndex])
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::BlockPointer,
                                    failure);

                const uint64_t blockSize = (uint64_t{1} << fields_.BlocksBit) *
                                           static_cast<uint64_t>(fields_.EntryStride);
                const uint64_t entryOffset = static_cast<uint64_t>(within) * fields_.EntryStride;
                const uint64_t publishedBytes = blockIndex == observation.CurrentBlock
                                                    ? observation.ByteCursor
                                                    : blockSize;
                if (blockSize == 0 || blockSize > 64ull * 1024 * 1024 || publishedBytes > blockSize ||
                    entryOffset >= publishedBytes ||
                    static_cast<uint64_t>(fields_.HeaderOffset) > publishedBytes - entryOffset ||
                    sizeof(uint16_t) > publishedBytes - entryOffset - static_cast<uint64_t>(fields_.HeaderOffset))
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::EntryBounds,
                                    failure);

                const auto entry = AddOffset(block, static_cast<int64_t>(entryOffset));
                const auto headerAddress = entry ? AddOffset(*entry, fields_.HeaderOffset) : std::nullopt;
                uint16_t header = 0;
                if (!entry || !headerAddress)
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::EntryAddress,
                                    failure);
                if (!Read(*headerAddress, &header, sizeof(header), fresh))
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::HeaderRead,
                                    failure);
                const size_t length = header >> fields_.LengthShift;
                const bool wide = (header & fields_.WideMask) != 0;
                const size_t width = wide ? sizeof(uint16_t) : sizeof(uint8_t);
                const uint64_t textBytes = static_cast<uint64_t>(length) * width;
                if (length == 0)
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::ZeroLengthEntry,
                                    failure);
                if (length > 1024 ||
                    static_cast<uint64_t>(fields_.StringOffset) > publishedBytes - entryOffset ||
                    textBytes > publishedBytes - entryOffset - static_cast<uint64_t>(fields_.StringOffset))
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::EntryBounds,
                                    failure);

                const auto textAddress = entry ? AddOffset(*entry, fields_.StringOffset) : std::nullopt;
                if (!textAddress)
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::TextAddress,
                                    failure);
                std::vector<uint8_t> text(static_cast<size_t>(textBytes));
                if (!Read(*textAddress, text.data(), text.size(), fresh) ||
                    !decoder_.Apply(text.data(), text.size(), length, wide))
                    return Remember(stable, std::nullopt, out, fresh, ProvisionalPoolResolveFailure::TextReadOrDecode,
                                    failure);

                if (wide)
                {
                    if (!decoding::DecodeUtf16LeToUtf8(text.data(), text.size(), decoded.Text) ||
                        !decoding::IsPrintableUtf8(decoded.Text))
                        return Remember(stable, std::nullopt, out, fresh,
                                        ProvisionalPoolResolveFailure::WideTextValidation, failure);
                }
                else
                {
                    if (!std::all_of(text.begin(), text.end(), [](uint8_t value)
                                     { return value >= 0x20 && value <= 0x7E; }))
                        return Remember(stable, std::nullopt, out, fresh,
                                        ProvisionalPoolResolveFailure::NarrowTextValidation, failure);
                    decoded.Text.assign(reinterpret_cast<const char *>(text.data()), text.size());
                }
                decoded.Block = blockIndex;
                decoded.Entry = *entry;
                decoded.Wide = wide;
                return Remember(stable, std::move(decoded), out, fresh, ProvisionalPoolResolveFailure::None,
                                failure);
            }

        private:
            bool Read(uintptr_t address, void *buffer, size_t size, bool fresh) const
            {
                if (size == 0 || address > UINTPTR_MAX - (size - 1) || !memory_.IsReadable(address, size))
                    return false;
                const memory::ReadResult result = fresh ? memory_.ReadFreshBytes(address, buffer, size)
                                                        : memory_.ReadBytes(address, buffer, size);
                return result.Ok();
            }

            struct CachedResolution
            {
                std::optional<ProvisionalPoolName> Name;
                ProvisionalPoolResolveFailure Failure = ProvisionalPoolResolveFailure::None;
            };

            bool Remember(uint32_t stable, std::optional<ProvisionalPoolName> value,
                          ProvisionalPoolName &out, bool fresh, ProvisionalPoolResolveFailure failureReason,
                          ProvisionalPoolResolveFailure *failure)
            {
                if (!fresh)
                    cache_.emplace(stable, CachedResolution{value, failureReason});
                if (failure)
                    *failure = failureReason;
                if (!value)
                    return false;
                out = std::move(*value);
                return true;
            }

            const MemoryView &memory_;
            const NameValidation &validation_;
            NamePoolFields fields_;
            NameTextCodec decoder_;
            std::unordered_map<uint32_t, CachedResolution> cache_;
        };

        struct ProvisionalNameSample
        {
            uintptr_t Object = 0;
            uintptr_t NameAddress = 0;
            int32_t ObjectIndex = -1;
            int32_t RawIndex = -1;
            ProvisionalPoolName Name;
        };

        class ExploratoryMemoryView final : public MemoryView
        {
        public:
            explicit ExploratoryMemoryView(const MemoryView &source) : source_(source) {}

            [[nodiscard]] bool IsInitialized() const override { return source_.IsInitialized(); }
            [[nodiscard]] bool IsReadable(uintptr_t address, size_t size) const override
            {
                const bool readable = source_.IsReadable(address, size);
                readFailures_ += !readable;
                return readable;
            }
            [[nodiscard]] bool IsExecutable(uintptr_t address, size_t size) const override
            {
                return source_.IsExecutable(address, size);
            }
            [[nodiscard]] std::span<const memory::MemoryRegion> Regions() const override { return source_.Regions(); }
            [[nodiscard]] uint64_t AddressSpaceGeneration() const override { return source_.AddressSpaceGeneration(); }
            [[nodiscard]] memory::ReadResult ReadBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                const memory::ReadResult result = source_.ReadFreshBytes(address, buffer, size);
                readFailures_ += !result.Ok();
                return result;
            }
            [[nodiscard]] memory::ReadResult ReadFreshBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                const memory::ReadResult result = source_.ReadFreshBytes(address, buffer, size);
                readFailures_ += !result.Ok();
                return result;
            }
            [[nodiscard]] uint64_t ReadFailures() const { return readFailures_; }

        private:
            const MemoryView &source_;
            mutable uint64_t readFailures_ = 0;
        };

        const char *ProvisionalPoolResolveFailureName(ProvisionalPoolResolveFailure failure)
        {
            switch (failure)
            {
            case ProvisionalPoolResolveFailure::BlockOrPublishedBoundary:
                return "block-or-published-boundary";
            case ProvisionalPoolResolveFailure::BlockPointer:
                return "block-pointer-mismatch";
            case ProvisionalPoolResolveFailure::EntryAddress:
                return "entry-address";
            case ProvisionalPoolResolveFailure::HeaderRead:
                return "header-read";
            case ProvisionalPoolResolveFailure::ZeroLengthEntry:
                return "zero-length-entry-unsupported";
            case ProvisionalPoolResolveFailure::EntryBounds:
                return "entry-bounds";
            case ProvisionalPoolResolveFailure::TextAddress:
                return "text-address";
            case ProvisionalPoolResolveFailure::TextReadOrDecode:
                return "text-decode";
            case ProvisionalPoolResolveFailure::WideTextValidation:
                return "wide-text-validation";
            case ProvisionalPoolResolveFailure::NarrowTextValidation:
                return "narrow-text-validation";
            case ProvisionalPoolResolveFailure::None:
                return "none";
            }
            return "unknown";
        }

        NamePoolWideSearchDiagnostics FindSupplementalWideObjectWitnesses(
            const LimitedMemoryView &memory, const StoreObservation &store, const HeaderCandidate &header,
            const NameValidation &validation, const NamePoolFields &fields,
            int32_t nameOffset, std::span<const ProvisionalNameSample> originalSamples,
            const std::set<uintptr_t> &originalWideEntries, uint64_t generation,
            NamePoolWitnessDiagnostics &diagnostics, std::vector<ProvisionalNameSample> &additionalSamples)
        {
            constexpr uint64_t kMaxWideSearchObjects = 262144;
            constexpr uint64_t kMaxWideSearchReads = 1048576;
            constexpr uint64_t kMaxTotalWideSearchObjects = 1048576;
            constexpr uint64_t kMaxTotalWideSearchReads = 4194304;
            NamePoolWideSearchDiagnostics search;
            search.ContractIndex = validation.ContractIndex;
            search.Root = validation.Root;
            search.ObjectRoot = header.Root;
            search.UObjectNameOffset = nameOffset;
            search.Fields = fields;
            search.OriginalObjects = static_cast<uint32_t>(originalSamples.size());
            search.ObjectCount = header.Count > 0 ? static_cast<uint32_t>(header.Count) : 0;
            search.TotalObjectBudget = kMaxTotalWideSearchObjects;
            search.TotalReadBudget = kMaxTotalWideSearchReads;
            search.SearchBudget = kMaxNamePoolWideSearchRecords;
            search.WideEntriesBefore = static_cast<uint32_t>(originalWideEntries.size());
            search.WideEntriesAfter = search.WideEntriesBefore;
            ++diagnostics.WideSearchEligibleCandidates;
            if (diagnostics.WideSearches.size() >= kMaxNamePoolWideSearchRecords ||
                diagnostics.WideSearchSlotsScanned >= kMaxTotalWideSearchObjects ||
                diagnostics.WideSearchReadOperations >= kMaxTotalWideSearchReads)
            {
                ++diagnostics.WideSearchCandidatesSkipped;
                return search;
            }
            search.ObjectBudget = std::min(kMaxWideSearchObjects,
                                           kMaxTotalWideSearchObjects - diagnostics.WideSearchSlotsScanned);
            search.ReadBudget = std::min(kMaxWideSearchReads,
                                         kMaxTotalWideSearchReads - diagnostics.WideSearchReadOperations);
            LimitedMemoryView budgetedMemory(memory, search.ReadBudget);
            ExploratoryMemoryView exploratoryMemory(budgetedMemory);
            ProvisionalPoolReader reader(exploratoryMemory, validation, fields, *validation.Decoder);
            const auto snapshotMatches = [&](size_t chunkIndex)
            {
                const auto &observation = *validation.ProvisionalPool;
                const auto blockAddress = AddOffset(validation.BlocksAddress, observation.CurrentBlockOffset);
                const auto cursorAddress = AddOffset(validation.BlocksAddress, observation.ByteCursorOffset);
                uintptr_t storage = 0;
                int32_t count = 0;
                uint32_t currentBlock = 0;
                uint32_t byteCursor = 0;
                if (!blockAddress || !cursorAddress ||
                    !ReadPointer(exploratoryMemory, header.ObjectsAddress, storage) ||
                    !ReadInt32(exploratoryMemory, header.CountAddress, count) ||
                    !ReadExact(exploratoryMemory, *blockAddress, &currentBlock, sizeof(currentBlock)) ||
                    !ReadExact(exploratoryMemory, *cursorAddress, &byteCursor, sizeof(byteCursor)))
                {
                    ++search.UnknownReads;
                    return false;
                }
                if (storage != store.Root || count != header.Count ||
                    currentBlock != observation.CurrentBlock || byteCursor != observation.ByteCursor)
                {
                    search.SnapshotChanged = true;
                    return false;
                }
                if (!store.Fixed)
                {
                    const auto chunkSlot = AddOffset(storage, static_cast<int64_t>(chunkIndex) * sizeof(uintptr_t));
                    uintptr_t chunk = 0;
                    if (!chunkSlot || !ReadPointer(exploratoryMemory, *chunkSlot, chunk))
                    {
                        ++search.UnknownReads;
                        return false;
                    }
                    if (chunk != store.Chunks[chunkIndex])
                    {
                        search.SnapshotChanged = true;
                        return false;
                    }
                }
                return true;
            };
            std::set<int32_t> originalIndices;
            for (const ProvisionalNameSample &sample : originalSamples)
                originalIndices.insert(sample.ObjectIndex);
            std::set<uintptr_t> wideEntries = originalWideEntries;
            search.Stop = NamePoolWideSearchStop::ObjectStoreExhausted;
            for (int32_t objectIndex = 0; objectIndex < header.Count; ++objectIndex)
            {
                if (memory.AddressSpaceGeneration() != generation)
                {
                    search.Stop = NamePoolWideSearchStop::GenerationChanged;
                    break;
                }
                if (memory.Exhausted())
                {
                    search.Stop = NamePoolWideSearchStop::GlobalReadBudget;
                    break;
                }
                if (budgetedMemory.Operations() >= search.ReadBudget)
                {
                    search.Stop = NamePoolWideSearchStop::ReadBudget;
                    break;
                }
                if (search.SlotsScanned >= search.ObjectBudget)
                {
                    search.Stop = NamePoolWideSearchStop::ObjectBudget;
                    break;
                }
                ++search.SlotsScanned;
                if (originalIndices.contains(objectIndex))
                {
                    ++search.OriginalObjectsSkipped;
                    continue;
                }
                const size_t chunkIndex = store.Fixed ? 0 : static_cast<size_t>(objectIndex / header.ElementsPerChunk);
                const int32_t within = store.Fixed ? objectIndex : objectIndex % header.ElementsPerChunk;
                if (chunkIndex >= store.Chunks.size())
                {
                    ++search.UnknownReads;
                    continue;
                }
                const auto item = AddOffset(store.Chunks[chunkIndex], static_cast<int64_t>(within) * store.Layout.Stride);
                uintptr_t object = 0;
                if (!item || !ReadPointer(exploratoryMemory, *item, object))
                {
                    ++search.UnknownReads;
                    continue;
                }
                if (object == 0)
                {
                    ++search.EmptySlots;
                    continue;
                }
                ++search.ObjectsChecked;
                bool objectReadFailed = false;
                const auto indexAddress = AddOffset(object, store.Layout.IndexOffset);
                int32_t reportedIndex = -1;
                if (!IsLikelyObject(exploratoryMemory, object, &objectReadFailed))
                {
                    if (objectReadFailed)
                        ++search.UnknownReads;
                    else
                        ++search.RejectedObjects;
                    continue;
                }
                if (!indexAddress || !ReadInt32(exploratoryMemory, *indexAddress, reportedIndex))
                {
                    ++search.UnknownReads;
                    continue;
                }
                if (reportedIndex != objectIndex)
                {
                    ++search.RejectedObjects;
                    continue;
                }
                const auto nameAddress = AddOffset(object, nameOffset);
                int32_t rawIndex = -1;
                if (!nameAddress || !ReadInt32(exploratoryMemory, *nameAddress, rawIndex))
                {
                    ++search.UnknownReads;
                    continue;
                }
                ProvisionalPoolName name;
                ProvisionalPoolResolveFailure resolveFailure = ProvisionalPoolResolveFailure::None;
                const uint64_t failuresBefore = exploratoryMemory.ReadFailures();
                // 不缓存探索性失败，避免未读证据在重复 ID 上被误判为语义反证
                if (rawIndex < 0 || !reader.Resolve(rawIndex, name, true, &resolveFailure))
                {
                    if (exploratoryMemory.ReadFailures() != failuresBefore)
                    {
                        ++search.UnknownReads;
                        continue;
                    }
                    if (resolveFailure == ProvisionalPoolResolveFailure::BlockPointer)
                    {
                        search.SnapshotChanged = true;
                        search.Stop = NamePoolWideSearchStop::SnapshotUnconfirmed;
                        break;
                    }
                    if (resolveFailure == ProvisionalPoolResolveFailure::ZeroLengthEntry)
                    {
                        // length=0 可能属于当前 observation reader 未支持的 outlined 记录，不能据此否定整池
                        ++search.UnsupportedEntries;
                        continue;
                    }
                    // 快照变化和读取不全不能作为排除另一布局的语义反证
                    uintptr_t confirmedObject = 0;
                    int32_t confirmedIndex = -1;
                    int32_t confirmedNameIndex = -1;
                    if (!snapshotMatches(chunkIndex))
                    {
                        search.Stop = NamePoolWideSearchStop::SnapshotUnconfirmed;
                        break;
                    }
                    if (!ReadPointer(exploratoryMemory, *item, confirmedObject) ||
                        !ReadInt32(exploratoryMemory, *indexAddress, confirmedIndex) ||
                        !ReadInt32(exploratoryMemory, *nameAddress, confirmedNameIndex))
                    {
                        ++search.UnknownReads;
                        search.Stop = NamePoolWideSearchStop::SnapshotUnconfirmed;
                        break;
                    }
                    if (confirmedObject != object || confirmedIndex != objectIndex || confirmedNameIndex != rawIndex)
                    {
                        search.SnapshotChanged = true;
                        search.Stop = NamePoolWideSearchStop::SnapshotUnconfirmed;
                        break;
                    }
                    search.ContradictingObjectIndex = objectIndex;
                    search.ContradictingNameIndex = rawIndex;
                    search.ContradictionReason = rawIndex < 0 ? "negative-name-id"
                                                              : ProvisionalPoolResolveFailureName(resolveFailure);
                    search.Stop = NamePoolWideSearchStop::NameContradiction;
                    break;
                }
                ++search.NamesResolved;
                if (!name.Wide || !wideEntries.insert(name.Entry).second)
                    continue;
                search.AddedObjects.push_back({object, *item, *nameAddress, name.Entry, objectIndex,
                                               store.Layout.IndexOffset, rawIndex, name.Block, true, name.Text});
                additionalSamples.push_back({object, *nameAddress, objectIndex, rawIndex, std::move(name)});
                search.WideEntriesAfter = static_cast<uint32_t>(wideEntries.size());
                if (wideEntries.size() >= 2)
                {
                    search.Stop = NamePoolWideSearchStop::EnoughWideEntries;
                    break;
                }
            }
            search.ReadOperations = budgetedMemory.Operations();
            search.ReadFailures = exploratoryMemory.ReadFailures();
            diagnostics.WideSearchSlotsScanned += search.SlotsScanned;
            diagnostics.WideSearchReadOperations += search.ReadOperations;
            if (budgetedMemory.Exhausted())
                search.Stop = NamePoolWideSearchStop::ReadBudget;
            if (memory.Exhausted())
                search.Stop = NamePoolWideSearchStop::GlobalReadBudget;
            if (memory.AddressSpaceGeneration() != generation)
                search.Stop = NamePoolWideSearchStop::GenerationChanged;
            return search;
        }

        void RecordProvisionalPoolResolveFailure(ProvisionalPoolResolveFailure failure,
                                                 uint32_t &blockBoundary, uint32_t &blockPointer,
                                                 uint32_t &entryAddress, uint32_t &headerRead,
                                                 uint32_t &entryBounds, uint32_t &textAddress,
                                                 uint32_t &textReadOrDecode, uint32_t &wideTextValidation,
                                                 uint32_t &narrowTextValidation,
                                                 NamePoolWitnessDiagnostics &diagnostics)
        {
            switch (failure)
            {
            case ProvisionalPoolResolveFailure::BlockOrPublishedBoundary:
                ++blockBoundary;
                ++diagnostics.ResolveBlockOrBoundaryFailures;
                break;
            case ProvisionalPoolResolveFailure::BlockPointer:
                ++blockPointer;
                ++diagnostics.ResolveBlockPointerFailures;
                break;
            case ProvisionalPoolResolveFailure::EntryAddress:
                ++entryAddress;
                ++diagnostics.ResolveEntryAddressFailures;
                break;
            case ProvisionalPoolResolveFailure::HeaderRead:
                ++headerRead;
                ++diagnostics.ResolveHeaderReadFailures;
                break;
            case ProvisionalPoolResolveFailure::ZeroLengthEntry:
            case ProvisionalPoolResolveFailure::EntryBounds:
                ++entryBounds;
                ++diagnostics.ResolveEntryBoundsFailures;
                break;
            case ProvisionalPoolResolveFailure::TextAddress:
                ++textAddress;
                ++diagnostics.ResolveTextAddressFailures;
                break;
            case ProvisionalPoolResolveFailure::TextReadOrDecode:
                ++textReadOrDecode;
                ++diagnostics.ResolveTextReadOrDecodeFailures;
                break;
            case ProvisionalPoolResolveFailure::WideTextValidation:
                ++wideTextValidation;
                ++diagnostics.ResolveWideTextValidationFailures;
                break;
            case ProvisionalPoolResolveFailure::NarrowTextValidation:
                ++narrowTextValidation;
                ++diagnostics.ResolveNarrowTextValidationFailures;
                break;
            case ProvisionalPoolResolveFailure::None:
                break;
            }
        }

        constexpr uint32_t NamePoolWitnessGateMask(NamePoolWitnessRejectGate gate)
        {
            return static_cast<uint32_t>(gate);
        }

        uint32_t NamePoolWitnessGateCount(uint32_t mask)
        {
            uint32_t count = 0;
            while (mask != 0)
            {
                count += mask & 1u;
                mask >>= 1;
            }
            return count;
        }

        uint64_t NamePoolWitnessDeficit(const NamePoolWitnessNearMiss &candidate)
        {
            const uint64_t resolved = candidate.ObjectsTested - candidate.NamesResolved;
            const uint64_t unique = candidate.MinimumUniqueNames > candidate.UniqueNames
                                        ? candidate.MinimumUniqueNames - candidate.UniqueNames
                                        : 0;
            const uint64_t blocks = candidate.BlocksWitnessed < 2 ? 2 - candidate.BlocksWitnessed : 0;
            const uint64_t narrow = candidate.NarrowEntries < 2 ? 2 - candidate.NarrowEntries : 0;
            const uint64_t wide = candidate.WideEntries < 2 ? 2 - candidate.WideEntries : 0;
            const uint64_t known = !candidate.WideMaskUniquelyAnchoredByPrefix && candidate.KnownNames < 2
                                       ? 2 - candidate.KnownNames
                                       : 0;
            const uint64_t aliases = candidate.InternalIndexAliases > candidate.InternalIndexAliasLimit
                                         ? candidate.InternalIndexAliases - candidate.InternalIndexAliasLimit
                                         : 0;
            return resolved + unique + blocks + narrow + wide + known + aliases;
        }

        bool BetterNamePoolWitnessNearMiss(const NamePoolWitnessNearMiss &left,
                                           const NamePoolWitnessNearMiss &right)
        {
            const uint32_t leftFailed = NamePoolWitnessGateCount(left.RejectGateMask);
            const uint32_t rightFailed = NamePoolWitnessGateCount(right.RejectGateMask);
            if (leftFailed != rightFailed)
                return leftFailed < rightFailed;
            const uint64_t leftDeficit = NamePoolWitnessDeficit(left);
            const uint64_t rightDeficit = NamePoolWitnessDeficit(right);
            if (leftDeficit != rightDeficit)
                return leftDeficit < rightDeficit;
            if (left.NamesResolved != right.NamesResolved)
                return left.NamesResolved > right.NamesResolved;
            if (left.UniqueNames != right.UniqueNames)
                return left.UniqueNames > right.UniqueNames;
            if (left.BlocksWitnessed != right.BlocksWitnessed)
                return left.BlocksWitnessed > right.BlocksWitnessed;
            if (left.NarrowEntries != right.NarrowEntries)
                return left.NarrowEntries > right.NarrowEntries;
            if (left.WideEntries != right.WideEntries)
                return left.WideEntries > right.WideEntries;
            if (left.KnownNames != right.KnownNames)
                return left.KnownNames > right.KnownNames;
            if (left.InternalIndexAliases != right.InternalIndexAliases)
                return left.InternalIndexAliases < right.InternalIndexAliases;
            return std::tie(left.ContractIndex, left.Root, left.ObjectRoot, left.BlocksBit, left.WideMask,
                            left.EntryStride, left.UObjectNameOffset) <
                   std::tie(right.ContractIndex, right.Root, right.ObjectRoot, right.BlocksBit, right.WideMask,
                            right.EntryStride, right.UObjectNameOffset);
        }

        void RememberNamePoolWitnessNearMiss(NamePoolWitnessDiagnostics &diagnostics,
                                             NamePoolWitnessNearMiss candidate)
        {
            constexpr size_t kMaxLoggedNearMisses = 8;
            const auto key = std::make_tuple(candidate.ContractIndex, candidate.Root, candidate.ObjectRoot,
                                             candidate.UObjectNameOffset);
            const auto [summaryIndex, inserted] = diagnostics.NameOffsetSummaryIndices.try_emplace(
                key, diagnostics.NameOffsets.size());
            if (inserted)
            {
                NamePoolWitnessOffsetSummary summary;
                summary.ContractIndex = candidate.ContractIndex;
                summary.Root = candidate.Root;
                summary.ObjectRoot = candidate.ObjectRoot;
                summary.UObjectNameOffset = candidate.UObjectNameOffset;
                diagnostics.NameOffsets.push_back(std::move(summary));
            }
            NamePoolWitnessOffsetSummary &summary = diagnostics.NameOffsets[summaryIndex->second];
            ++summary.CombinationsTested;
            summary.CombinationsWithAnyResolvedName += candidate.NamesResolved != 0;
            summary.CombinationsFullyResolved += candidate.NamesResolved == candidate.ObjectsTested;
            summary.MaximumResolvedNames = std::max(summary.MaximumResolvedNames, candidate.NamesResolved);
            summary.MaximumUniqueNames = std::max(summary.MaximumUniqueNames, candidate.UniqueNames);
            summary.MaximumBlocksWitnessed = std::max(summary.MaximumBlocksWitnessed, candidate.BlocksWitnessed);
            summary.MaximumNarrowEntries = std::max(summary.MaximumNarrowEntries, candidate.NarrowEntries);
            summary.MaximumWideEntries = std::max(summary.MaximumWideEntries, candidate.WideEntries);
            summary.MaximumKnownNames = std::max(summary.MaximumKnownNames, candidate.KnownNames);
            if (!summary.HasBestCandidate || BetterNamePoolWitnessNearMiss(candidate, summary.BestCandidate))
            {
                summary.BestCandidate = candidate;
                summary.BestCandidate.NameSamples.clear();
                summary.HasBestCandidate = true;
            }

            diagnostics.NearMisses.push_back(candidate);
            std::stable_sort(diagnostics.NearMisses.begin(), diagnostics.NearMisses.end(),
                             BetterNamePoolWitnessNearMiss);
            if (diagnostics.NearMisses.size() > kMaxLoggedNearMisses)
                diagnostics.NearMisses.resize(kMaxLoggedNearMisses);
        }

        std::vector<NamePoolWitness> FindProvisionalNamePoolWitnesses(
            const LimitedMemoryView &memory, const StoreObservation &store, const HeaderCandidate &header,
            const ScanStats &full, bool objectStoreValidated, std::span<const NameValidation> validations,
            size_t &remainingCandidates,
            bool &searchComplete, bool &ambiguous, NamePoolWitnessDiagnostics &diagnostics)
        {
            constexpr size_t kMaxNamePoolWitnessSamples = 64;
            std::vector<NamePoolWitness> witnesses;
            ++diagnostics.SearchInvocations;
            for (const NameValidation &validation : validations)
            {
                if (validation.Family != NameStoreFamily::Pool || !validation.ProvisionalPool)
                    continue;
                ++diagnostics.ProvisionalPoolValidationsSeen;
                diagnostics.PoolValidationsWithoutDecoder += !validation.Decoder;
                diagnostics.PoolValidationsWithoutUsableRoot += !validation.RootUsable;
                diagnostics.PoolValidationsWithoutBlocksAddress += validation.BlocksAddress == 0;
            }
            const bool hasProvisionalPools = std::any_of(validations.begin(), validations.end(),
                                                         [](const NameValidation &validation)
                                                         {
                                                             return validation.Family == NameStoreFamily::Pool &&
                                                                    validation.Decoder && validation.RootUsable &&
                                                                    validation.ProvisionalPool &&
                                                                    validation.BlocksAddress != 0;
                                                         });
            if (!hasProvisionalPools)
            {
                ++diagnostics.InvocationsWithoutEligiblePool;
                return witnesses;
            }
            ++diagnostics.SearchesStarted;
            diagnostics.EligiblePoolContracts += static_cast<uint64_t>(std::count_if(
                validations.begin(), validations.end(), [](const NameValidation &validation)
                { return validation.Family == NameStoreFamily::Pool && validation.Decoder &&
                         validation.RootUsable && validation.ProvisionalPool && validation.BlocksAddress != 0; }));
            const uint64_t generation = memory.AddressSpaceGeneration();
            std::vector<const ObjectSample *> witnessObjects;
            const size_t witnessSampleCount = std::min(full.Samples.size(), kMaxNamePoolWitnessSamples);
            witnessObjects.reserve(witnessSampleCount);
            for (size_t index = 0; index < witnessSampleCount; ++index)
            {
                const size_t sampleIndex = witnessSampleCount == 1
                                               ? 0
                                               : index * (full.Samples.size() - 1) / (witnessSampleCount - 1);
                witnessObjects.push_back(&full.Samples[sampleIndex]);
            }
            if (witnessObjects.size() < 8)
            {
                ++diagnostics.InsufficientObjectSamples;
                searchComplete = false;
                return witnesses;
            }
            for (const NameValidation &validation : validations)
            {
                if (validation.Family != NameStoreFamily::Pool || !validation.Decoder ||
                    !validation.RootUsable || !validation.ProvisionalPool || validation.BlocksAddress == 0)
                    continue;
                const NameValidation::PoolObservation &observation = *validation.ProvisionalPool;
                if (observation.Blocks.empty())
                {
                    ++diagnostics.PoolContractsWithoutBlocks;
                    continue;
                }
                if (observation.Fields.HeaderOffset < 0 ||
                    observation.Fields.StringOffset < observation.Fields.HeaderOffset + 2 ||
                    observation.Fields.LengthShift < 1 || observation.Fields.LengthShift > 15)
                {
                    ++diagnostics.PoolContractsWithInvalidObservationShape;
                    continue;
                }
                if (!observation.BoundaryReadable)
                {
                    ++diagnostics.PoolContractsWithoutBoundary;
                    searchComplete = false;
                    continue;
                }

                std::vector<int32_t> strides = observation.EntryStrides;
                if (strides.empty() && (observation.Fields.EntryStride == 2 || observation.Fields.EntryStride == 4))
                    strides.push_back(observation.Fields.EntryStride);
                strides.erase(std::remove_if(strides.begin(), strides.end(), [](int32_t stride)
                                             { return stride != 2 && stride != 4; }),
                              strides.end());
                std::sort(strides.begin(), strides.end());
                strides.erase(std::unique(strides.begin(), strides.end()), strides.end());
                if (strides.empty())
                {
                    ++diagnostics.PoolContractsWithoutValidStride;
                    continue;
                }
                const bool hasKnownNarrowPrefix =
                    observation.KnownNarrowPrefix.size() >= kNamePoolNarrowPrefixWitnessCount;
                if (hasKnownNarrowPrefix)
                {
                    std::vector<int32_t> prefixCompatibleStrides;
                    prefixCompatibleStrides.reserve(strides.size());
                    for (const int32_t stride : strides)
                    {
                        uint64_t expectedOffset = 0;
                        bool compatible = true;
                        for (const NamePoolNarrowPrefixWitness &prefix : observation.KnownNarrowPrefix)
                        {
                            if (prefix.EntryOffset != expectedOffset)
                            {
                                compatible = false;
                                break;
                            }
                            const uint64_t rawSize = static_cast<uint64_t>(observation.Fields.StringOffset) +
                                                     prefix.Text.size();
                            const uint64_t strideBytes = static_cast<uint64_t>(stride);
                            expectedOffset += (rawSize + strideBytes - 1) / strideBytes * strideBytes;
                        }
                        if (compatible)
                            prefixCompatibleStrides.push_back(stride);
                        else
                            ++diagnostics.PoolStridesRejectedByKnownNarrowPrefix;
                    }
                    strides = std::move(prefixCompatibleStrides);
                    if (strides.empty())
                    {
                        ++diagnostics.PoolContractsWithoutPrefixCompatibleStride;
                        continue;
                    }
                }

                std::vector<int32_t> blockBits;
                if (observation.Fields.BlocksBit >= 8 && observation.Fields.BlocksBit <= 24)
                    blockBits.push_back(observation.Fields.BlocksBit);
                else
                {
                    for (int32_t bits = 8; bits <= 24; ++bits)
                        blockBits.push_back(bits);
                }
                std::vector<uint16_t> wideMasks;
                if (observation.Fields.WideMask != 0)
                    wideMasks.push_back(observation.Fields.WideMask);
                else
                {
                    for (int32_t bit = 0; bit < observation.Fields.LengthShift; ++bit)
                        wideMasks.push_back(static_cast<uint16_t>(uint16_t{1} << bit));
                }
                if (hasKnownNarrowPrefix)
                {
                    std::vector<uint16_t> compatibleWideMasks;
                    compatibleWideMasks.reserve(wideMasks.size());
                    for (const uint16_t wideMask : wideMasks)
                    {
                        const bool compatible = std::all_of(
                            observation.KnownNarrowPrefix.begin(), observation.KnownNarrowPrefix.end(),
                            [&](const NamePoolNarrowPrefixWitness &prefix)
                            { return (prefix.Header & wideMask) == 0; });
                        if (compatible)
                        {
                            compatibleWideMasks.push_back(wideMask);
                            ++diagnostics.WideMasksCompatibleWithKnownNarrowPrefix;
                        }
                        else
                        {
                            ++diagnostics.WideMasksRejectedByKnownNarrowPrefix;
                        }
                    }
                    wideMasks = std::move(compatibleWideMasks);
                    if (wideMasks.empty())
                    {
                        ++diagnostics.PoolContractsWithoutPrefixCompatibleWideMask;
                        continue;
                    }
                }
                // 仅完整枚举的单 bit 候选集被窄前缀 header 唯一约束时，才可替代对象名 known-name 锚点
                size_t prefixCompatibleMaskCount = 0;
                uint16_t prefixUniqueWideMask = 0;
                if (hasKnownNarrowPrefix)
                {
                    for (int32_t bit = 0; bit < observation.Fields.LengthShift; ++bit)
                    {
                        const uint16_t candidateMask = static_cast<uint16_t>(uint16_t{1} << bit);
                        if (std::all_of(observation.KnownNarrowPrefix.begin(), observation.KnownNarrowPrefix.end(),
                                        [&](const NamePoolNarrowPrefixWitness &prefix)
                                        { return (prefix.Header & candidateMask) == 0; }))
                        {
                            ++prefixCompatibleMaskCount;
                            prefixUniqueWideMask = candidateMask;
                        }
                    }
                }
                const bool wideMaskUniquelyAnchoredByPrefix = hasKnownNarrowPrefix &&
                                                              observation.Fields.LengthShift > 1 &&
                                                              prefixCompatibleMaskCount == 1 && wideMasks.size() == 1 &&
                                                              wideMasks.front() == prefixUniqueWideMask;

                for (const int32_t stride : strides)
                {
                    for (const int32_t blocksBit : blockBits)
                    {
                        for (const uint16_t wideMask : wideMasks)
                        {
                            NamePoolFields fields = observation.Fields;
                            fields.EntryStride = stride;
                            fields.BlocksBit = blocksBit;
                            fields.WideMask = wideMask;
                            if (!fields.Complete())
                            {
                                ++diagnostics.IncompleteFieldShapes;
                                continue;
                            }
                            ProvisionalPoolReader reader(memory, validation, fields, *validation.Decoder);
                            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x70; offset += 4)
                            {
                                if (Overlaps(offset, 4, store.Layout.IndexOffset, 4))
                                {
                                    ++diagnostics.OffsetsSkippedForInternalIndex;
                                    continue;
                                }
                                if (remainingCandidates == 0)
                                {
                                    ++diagnostics.CandidateBudgetExhaustions;
                                    searchComplete = false;
                                    return witnesses;
                                }
                                --remainingCandidates;
                                ++diagnostics.CandidateCombinationsTested;
                                size_t aliases = 0;
                                uint32_t fieldReadFailures = 0;
                                uint32_t invalidNameIds = 0;
                                uint32_t nameIdResolveFailures = 0;
                                uint32_t resolveBlockBoundaryFailures = 0;
                                uint32_t resolveBlockPointerFailures = 0;
                                uint32_t resolveEntryAddressFailures = 0;
                                uint32_t resolveHeaderReadFailures = 0;
                                uint32_t resolveEntryBoundsFailures = 0;
                                uint32_t resolveTextAddressFailures = 0;
                                uint32_t resolveTextReadOrDecodeFailures = 0;
                                uint32_t resolveWideTextValidationFailures = 0;
                                uint32_t resolveNarrowTextValidationFailures = 0;
                                std::set<std::string> knownObjectNames;
                                std::set<std::string> uniqueNames;
                                std::map<uint32_t, uint32_t> blocks;
                                std::vector<ProvisionalNameSample> samples;
                                std::set<uintptr_t> narrowEntrySites;
                                std::set<uintptr_t> wideEntrySites;
                                for (const ObjectSample *samplePointer : witnessObjects)
                                {
                                    if (memory.Exhausted())
                                    {
                                        ++diagnostics.SearchReadBudgetAborts;
                                        searchComplete = false;
                                        return witnesses;
                                    }
                                    const ObjectSample &sample = *samplePointer;
                                    const auto address = AddOffset(sample.Address, offset);
                                    int32_t rawIndex = -1;
                                    if (!address || !ReadInt32(memory, *address, rawIndex))
                                    {
                                        ++fieldReadFailures;
                                        ++diagnostics.NameFieldReadFailures;
                                        if (memory.Exhausted())
                                        {
                                            ++diagnostics.SearchReadBudgetAborts;
                                            searchComplete = false;
                                            return witnesses;
                                        }
                                        continue;
                                    }
                                    if (rawIndex < 0)
                                    {
                                        ++invalidNameIds;
                                        ++diagnostics.InvalidNameIds;
                                        continue;
                                    }
                                    ProvisionalPoolName name;
                                    ProvisionalPoolResolveFailure resolveFailure = ProvisionalPoolResolveFailure::None;
                                    if (!reader.Resolve(rawIndex, name, false, &resolveFailure))
                                    {
                                        ++nameIdResolveFailures;
                                        ++diagnostics.NameIdResolveFailures;
                                        RecordProvisionalPoolResolveFailure(
                                            resolveFailure, resolveBlockBoundaryFailures,
                                            resolveBlockPointerFailures, resolveEntryAddressFailures,
                                            resolveHeaderReadFailures, resolveEntryBoundsFailures,
                                            resolveTextAddressFailures, resolveTextReadOrDecodeFailures,
                                            resolveWideTextValidationFailures, resolveNarrowTextValidationFailures,
                                            diagnostics);
                                        if (memory.Exhausted())
                                        {
                                            ++diagnostics.SearchReadBudgetAborts;
                                            searchComplete = false;
                                            return witnesses;
                                        }
                                        continue;
                                    }
                                    if (rawIndex == sample.Index)
                                        ++aliases;
                                    if (std::find(std::begin(common::kUeHardcodedNames),
                                                  std::end(common::kUeHardcodedNames), std::string_view(name.Text)) !=
                                        std::end(common::kUeHardcodedNames))
                                        knownObjectNames.insert(name.Text);
                                    ++blocks[name.Block];
                                    (name.Wide ? wideEntrySites : narrowEntrySites).insert(name.Entry);
                                    uniqueNames.insert(name.Text);
                                    samples.push_back({sample.Address, *address, sample.Index, rawIndex, std::move(name)});
                                    if (memory.Exhausted())
                                    {
                                        ++diagnostics.SearchReadBudgetAborts;
                                        searchComplete = false;
                                        return witnesses;
                                    }
                                }
                                const size_t originalMinimumUnique = std::min<size_t>(
                                    8, std::max<size_t>(4, witnessObjects.size() / 4));
                                const bool indexOnlyShapeCandidate =
                                    validation.CodeDataTableShapeWitness &&
                                    wideMaskUniquelyAnchoredByPrefix && wideEntrySites.empty();
                                bool supplementalNameContradiction = false;
                                size_t additionalObjectCount = 0;
                                const bool codeShapeIndexOnlySearch =
                                    validation.CodeDataTableShapeWitness &&
                                    wideMaskUniquelyAnchoredByPrefix && wideEntrySites.empty();
                                if (objectStoreValidated && samples.size() == witnessObjects.size() &&
                                    uniqueNames.size() >= originalMinimumUnique && blocks.size() >= 2 &&
                                    narrowEntrySites.size() >= 2 && wideEntrySites.size() < 2 &&
                                    (knownObjectNames.size() >= 2 || wideMaskUniquelyAnchoredByPrefix) &&
                                    aliases * 10 < samples.size() * 9 && !codeShapeIndexOnlySearch)
                                {
                                    std::vector<ProvisionalNameSample> additionalSamples;
                                    NamePoolWideSearchDiagnostics wideSearch = FindSupplementalWideObjectWitnesses(
                                        memory, store, header, validation, fields, offset,
                                        samples, wideEntrySites, generation, diagnostics, additionalSamples);
                                    supplementalNameContradiction =
                                        wideSearch.Stop == NamePoolWideSearchStop::NameContradiction;
                                    // 未获得宽证据只说明本次定向搜索未闭合，不能据此排除此布局
                                    if (wideSearch.Stop != NamePoolWideSearchStop::EnoughWideEntries &&
                                        !supplementalNameContradiction)
                                        searchComplete = false;
                                    const NamePoolWideSearchStop stop = wideSearch.Stop;
                                    if (diagnostics.WideSearches.size() < kMaxNamePoolWideSearchRecords)
                                        diagnostics.WideSearches.push_back(std::move(wideSearch));
                                    if (stop == NamePoolWideSearchStop::GlobalReadBudget)
                                    {
                                        ++diagnostics.SearchReadBudgetAborts;
                                        searchComplete = false;
                                        return witnesses;
                                    }
                                    if (stop == NamePoolWideSearchStop::GenerationChanged)
                                    {
                                        ++diagnostics.SearchGenerationChanges;
                                        searchComplete = false;
                                        return witnesses;
                                    }
                                    additionalObjectCount = additionalSamples.size();
                                    for (ProvisionalNameSample &sample : additionalSamples)
                                    {
                                        aliases += sample.RawIndex == sample.ObjectIndex;
                                        if (std::find(std::begin(common::kUeHardcodedNames),
                                                      std::end(common::kUeHardcodedNames),
                                                      std::string_view(sample.Name.Text)) !=
                                            std::end(common::kUeHardcodedNames))
                                            knownObjectNames.insert(sample.Name.Text);
                                        ++blocks[sample.Name.Block];
                                        wideEntrySites.insert(sample.Name.Entry);
                                        uniqueNames.insert(sample.Name.Text);
                                        samples.push_back(std::move(sample));
                                    }
                                }
                                const size_t minimumResolved = witnessObjects.size() + additionalObjectCount;
                                const size_t minimumUnique = std::min<size_t>(
                                    8, std::max<size_t>(4, minimumResolved / 4));
                                // 所有抽样对象都必须形成跨块且窄宽混合的实际 UObject 名称关联
                                NamePoolWitnessNearMiss nearMiss;
                                nearMiss.ContractIndex = validation.ContractIndex;
                                nearMiss.Root = validation.Root;
                                nearMiss.ObjectRoot = header.Root;
                                nearMiss.EntryStride = stride;
                                nearMiss.BlocksBit = blocksBit;
                                nearMiss.WideMask = wideMask;
                                nearMiss.UObjectNameOffset = offset;
                                nearMiss.ObjectsTested = static_cast<uint32_t>(minimumResolved);
                                nearMiss.NameFieldReadFailures = fieldReadFailures;
                                nearMiss.InvalidNameIds = invalidNameIds;
                                nearMiss.NameIdResolveFailures = nameIdResolveFailures;
                                nearMiss.ResolveBlockOrBoundaryFailures = resolveBlockBoundaryFailures;
                                nearMiss.ResolveBlockPointerFailures = resolveBlockPointerFailures;
                                nearMiss.ResolveEntryAddressFailures = resolveEntryAddressFailures;
                                nearMiss.ResolveHeaderReadFailures = resolveHeaderReadFailures;
                                nearMiss.ResolveEntryBoundsFailures = resolveEntryBoundsFailures;
                                nearMiss.ResolveTextAddressFailures = resolveTextAddressFailures;
                                nearMiss.ResolveTextReadOrDecodeFailures = resolveTextReadOrDecodeFailures;
                                nearMiss.ResolveWideTextValidationFailures = resolveWideTextValidationFailures;
                                nearMiss.ResolveNarrowTextValidationFailures = resolveNarrowTextValidationFailures;
                                nearMiss.NamesResolved = static_cast<uint32_t>(samples.size());
                                nearMiss.UniqueNames = static_cast<uint32_t>(uniqueNames.size());
                                nearMiss.MinimumUniqueNames = static_cast<uint32_t>(minimumUnique);
                                nearMiss.BlocksWitnessed = static_cast<uint32_t>(blocks.size());
                                nearMiss.NarrowEntries = static_cast<uint32_t>(narrowEntrySites.size());
                                nearMiss.WideEntries = static_cast<uint32_t>(wideEntrySites.size());
                                nearMiss.KnownNames = static_cast<uint32_t>(knownObjectNames.size());
                                for (auto name = knownObjectNames.begin(); name != knownObjectNames.end() &&
                                                                           nearMiss.KnownNamesPreview.size() < 160;
                                     ++name)
                                {
                                    if (!nearMiss.KnownNamesPreview.empty())
                                        nearMiss.KnownNamesPreview += "|";
                                    nearMiss.KnownNamesPreview += *name;
                                }
                                nearMiss.InternalIndexAliases = static_cast<uint32_t>(aliases);
                                nearMiss.InternalIndexAliasLimit = samples.empty()
                                                                       ? 0
                                                                       : static_cast<uint32_t>((9 * samples.size() - 1) / 10);
                                const size_t diagnosticSampleCount =
                                    std::min<size_t>(kMaxNamePoolWitnessSamples, samples.size());
                                nearMiss.NameSamples.reserve(diagnosticSampleCount);
                                std::set<uint32_t> diagnosticSampleBlocks;
                                std::set<std::string> diagnosticSampleUniqueNames;
                                size_t diagnosticSampleNarrow = 0;
                                size_t diagnosticSampleWide = 0;
                                for (size_t sample = 0; sample < diagnosticSampleCount; ++sample)
                                {
                                    const size_t sampleIndex = diagnosticSampleCount == 1
                                                                   ? 0
                                                                   : sample * (samples.size() - 1) /
                                                                         (diagnosticSampleCount - 1);
                                    const ProvisionalNameSample &nameSample = samples[sampleIndex];
                                    nearMiss.NameSamples.push_back({nameSample.ObjectIndex, nameSample.RawIndex,
                                                                    nameSample.Name.Block, nameSample.Name.Wide,
                                                                    nameSample.Name.Text.substr(0, 48)});
                                    diagnosticSampleBlocks.insert(nameSample.Name.Block);
                                    diagnosticSampleUniqueNames.insert(nameSample.Name.Text);
                                    diagnosticSampleWide += nameSample.Name.Wide;
                                    diagnosticSampleNarrow += !nameSample.Name.Wide;
                                }
                                nearMiss.SampledObjects = static_cast<uint32_t>(diagnosticSampleCount);
                                nearMiss.SampledUniqueNames = static_cast<uint32_t>(diagnosticSampleUniqueNames.size());
                                nearMiss.SampledBlocks = static_cast<uint32_t>(diagnosticSampleBlocks.size());
                                nearMiss.SampledNarrowEntries = static_cast<uint32_t>(diagnosticSampleNarrow);
                                nearMiss.SampledWideEntries = static_cast<uint32_t>(diagnosticSampleWide);
                                if (samples.size() < minimumResolved)
                                {
                                    ++diagnostics.RejectResolvedCoverage;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::ResolvedCoverage);
                                }
                                if (uniqueNames.size() < minimumUnique)
                                {
                                    ++diagnostics.RejectUniqueNames;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::UniqueNames);
                                }
                                if (blocks.size() < 2)
                                {
                                    ++diagnostics.RejectBlockCoverage;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::BlockCoverage);
                                }
                                if (narrowEntrySites.size() < 2)
                                {
                                    ++diagnostics.RejectNarrowEntries;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::NarrowEntries);
                                }
                                if (wideEntrySites.size() < 2 && !indexOnlyShapeCandidate)
                                {
                                    ++diagnostics.RejectWideEntries;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::WideEntries);
                                }
                                if (knownObjectNames.size() < 2 && !wideMaskUniquelyAnchoredByPrefix)
                                {
                                    ++diagnostics.RejectIndependentAnchor;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::IndependentAnchor);
                                }
                                if (!samples.empty() && aliases * 10 >= samples.size() * 9)
                                {
                                    ++diagnostics.RejectInternalIndexAlias;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::InternalIndexAlias);
                                }
                                if (supplementalNameContradiction)
                                {
                                    ++diagnostics.RejectSupplementalNameContradiction;
                                    nearMiss.RejectGateMask |=
                                        NamePoolWitnessGateMask(NamePoolWitnessRejectGate::SupplementalNameContradiction);
                                }
                                nearMiss.EntryHeaderOffset = fields.HeaderOffset;
                                nearMiss.EntryStringOffset = fields.StringOffset;
                                nearMiss.EntryLengthShift = fields.LengthShift;
                                nearMiss.DecoderFamily = static_cast<uint8_t>(validation.Decoder->Family);
                                nearMiss.DecoderKey = validation.Decoder->Key;
                                nearMiss.NarrowPrefixHeadersTested =
                                    static_cast<uint32_t>(observation.KnownNarrowPrefix.size());
                                nearMiss.NarrowPrefixHeadersCompatible =
                                    hasKnownNarrowPrefix ? nearMiss.NarrowPrefixHeadersTested : 0;
                                nearMiss.WideMaskUniquelyAnchoredByPrefix = wideMaskUniquelyAnchoredByPrefix;
                                if (nearMiss.RejectGateMask != 0)
                                {
                                    ++diagnostics.CandidateCombinationsRejected;
                                    RememberNamePoolWitnessNearMiss(diagnostics, nearMiss);
                                    continue;
                                }
                                ++diagnostics.CandidatesPassedEvidenceGates;

                                const auto recordFreshFailure = [&](NamePoolWitnessFreshFailure failure)
                                {
                                    if (nearMiss.FreshFailure == NamePoolWitnessFreshFailure::None)
                                    {
                                        nearMiss.FreshFailure = failure;
                                        ++diagnostics.FreshFailureCounts[static_cast<size_t>(failure)];
                                    }
                                    else if (failure == NamePoolWitnessFreshFailure::ReadBudget &&
                                             nearMiss.FreshFailure != NamePoolWitnessFreshFailure::ReadBudget)
                                    {
                                        --diagnostics.FreshFailureCounts[static_cast<size_t>(nearMiss.FreshFailure)];
                                        nearMiss.FreshFailure = failure;
                                        ++diagnostics.FreshFailureCounts[static_cast<size_t>(failure)];
                                    }
                                };
                                nearMiss.FreshConfirmationAttempted = true;
                                ++diagnostics.FreshConfirmationAttempts;
                                const bool generationChanged = memory.AddressSpaceGeneration() != generation;
                                bool freshConfirmed = !generationChanged;
                                if (!freshConfirmed)
                                {
                                    recordFreshFailure(NamePoolWitnessFreshFailure::GenerationChanged);
                                }
                                uintptr_t freshStorage = 0;
                                int32_t freshCount = 0;
                                if (freshConfirmed &&
                                    !memory.ReadFreshBytes(header.ObjectsAddress, &freshStorage,
                                                           sizeof(freshStorage))
                                         .Ok())
                                {
                                    recordFreshFailure(NamePoolWitnessFreshFailure::RootRead);
                                    freshConfirmed = false;
                                }
                                if (freshConfirmed && freshStorage != store.Root)
                                {
                                    recordFreshFailure(NamePoolWitnessFreshFailure::RootMismatch);
                                    freshConfirmed = false;
                                }
                                if (freshConfirmed &&
                                    !memory.ReadFreshBytes(header.CountAddress, &freshCount, sizeof(freshCount)).Ok())
                                {
                                    recordFreshFailure(NamePoolWitnessFreshFailure::CountRead);
                                    freshConfirmed = false;
                                }
                                if (freshConfirmed && freshCount != header.Count)
                                {
                                    recordFreshFailure(NamePoolWitnessFreshFailure::CountMismatch);
                                    freshConfirmed = false;
                                }
                                for (const ProvisionalNameSample &sample : samples)
                                {
                                    if (!freshConfirmed)
                                        break;
                                    const size_t chunkIndex = store.Fixed
                                                                  ? 0
                                                                  : static_cast<size_t>(sample.ObjectIndex /
                                                                                        header.ElementsPerChunk);
                                    const int32_t within = store.Fixed
                                                               ? sample.ObjectIndex
                                                               : sample.ObjectIndex % header.ElementsPerChunk;
                                    if (chunkIndex >= store.Chunks.size())
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::ChunkIndex);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!store.Fixed)
                                    {
                                        const auto chunkSlot = AddOffset(store.Root,
                                                                         static_cast<int64_t>(chunkIndex) *
                                                                             sizeof(uintptr_t));
                                        uintptr_t chunk = 0;
                                        if (!chunkSlot)
                                        {
                                            recordFreshFailure(NamePoolWitnessFreshFailure::Address);
                                            freshConfirmed = false;
                                            break;
                                        }
                                        if (!memory.ReadFreshBytes(*chunkSlot, &chunk, sizeof(chunk)).Ok() ||
                                            chunk != store.Chunks[chunkIndex])
                                        {
                                            recordFreshFailure(NamePoolWitnessFreshFailure::ChunkPointer);
                                            freshConfirmed = false;
                                            break;
                                        }
                                    }
                                    const auto item = AddOffset(store.Chunks[chunkIndex],
                                                                static_cast<int64_t>(within) * store.Layout.Stride);
                                    const auto indexAddress = AddOffset(sample.Object, store.Layout.IndexOffset);
                                    uintptr_t storedObject = 0;
                                    int32_t storedIndex = -1;
                                    uintptr_t vtable = 0;
                                    uintptr_t function = 0;
                                    int32_t rawIndex = -1;
                                    ProvisionalPoolName freshName;
                                    if (!item || !indexAddress)
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::Address);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!memory.ReadFreshBytes(*item, &storedObject, sizeof(storedObject)).Ok() ||
                                        storedObject != sample.Object)
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::ObjectIdentity);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!memory.ReadFreshBytes(*indexAddress, &storedIndex, sizeof(storedIndex)).Ok() ||
                                        storedIndex != sample.ObjectIndex)
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::InternalIndex);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!memory.ReadFreshBytes(sample.Object, &vtable, sizeof(vtable)).Ok() || vtable == 0)
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::Vtable);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!memory.ReadFreshBytes(vtable, &function, sizeof(function)).Ok() ||
                                        function == 0 || !memory.IsExecutable(function, sizeof(uintptr_t)))
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::Function);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!memory.ReadFreshBytes(sample.NameAddress, &rawIndex, sizeof(rawIndex)).Ok() ||
                                        rawIndex != sample.RawIndex)
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::NameId);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (!reader.Resolve(rawIndex, freshName, true) ||
                                        freshName.Text != sample.Name.Text || freshName.Block != sample.Name.Block ||
                                        freshName.Wide != sample.Name.Wide)
                                    {
                                        recordFreshFailure(NamePoolWitnessFreshFailure::NameResolve);
                                        freshConfirmed = false;
                                        break;
                                    }
                                    if (memory.Exhausted())
                                    {
                                        ++diagnostics.FreshConfirmationReadBudgetAborts;
                                        ++diagnostics.FreshConfirmationFailures;
                                        recordFreshFailure(NamePoolWitnessFreshFailure::ReadBudget);
                                        RememberNamePoolWitnessNearMiss(diagnostics, nearMiss);
                                        searchComplete = false;
                                        return witnesses;
                                    }
                                }
                                if (memory.Exhausted())
                                {
                                    ++diagnostics.FreshConfirmationReadBudgetAborts;
                                    ++diagnostics.FreshConfirmationFailures;
                                    recordFreshFailure(NamePoolWitnessFreshFailure::ReadBudget);
                                    RememberNamePoolWitnessNearMiss(diagnostics, nearMiss);
                                    searchComplete = false;
                                    return witnesses;
                                }
                                if (memory.AddressSpaceGeneration() != generation)
                                {
                                    recordFreshFailure(NamePoolWitnessFreshFailure::GenerationChanged);
                                    freshConfirmed = false;
                                }
                                if (!freshConfirmed)
                                {
                                    ++diagnostics.FreshConfirmationFailures;
                                    RememberNamePoolWitnessNearMiss(diagnostics, nearMiss);
                                    searchComplete = false;
                                    continue;
                                }
                                nearMiss.FreshConfirmed = true;
                                RememberNamePoolWitnessNearMiss(diagnostics, nearMiss);

                                NamePoolWitness witness;
                                witness.ContractIndex = validation.ContractIndex;
                                witness.Root = validation.Root;
                                witness.ObjectRoot = header.Root;
                                witness.StorageRoot = store.Root;
                                witness.Fields = fields;
                                witness.Decoder = *validation.Decoder;
                                uint64_t prefixOffset = 0;
                                witness.KnownNarrowPrefix.reserve(observation.KnownNarrowPrefix.size());
                                for (const NamePoolNarrowPrefixWitness &observedPrefix :
                                     observation.KnownNarrowPrefix)
                                {
                                    NamePoolNarrowPrefixWitness prefix = observedPrefix;
                                    prefix.EntryOffset = prefixOffset;
                                    witness.KnownNarrowPrefix.push_back(std::move(prefix));
                                    const uint64_t rawSize = static_cast<uint64_t>(fields.StringOffset) +
                                                             observedPrefix.Text.size();
                                    const uint64_t strideBytes = static_cast<uint64_t>(stride);
                                    prefixOffset += (rawSize + strideBytes - 1) / strideBytes * strideBytes;
                                }
                                witness.UObjectNameOffset = offset;
                                witness.InternalIndexOffset = store.Layout.IndexOffset;
                                witness.ObjectsTested = static_cast<uint32_t>(minimumResolved);
                                witness.NamesResolved = static_cast<uint32_t>(samples.size());
                                witness.UniqueNames = static_cast<uint32_t>(uniqueNames.size());
                                witness.BlocksWitnessed = static_cast<uint32_t>(blocks.size());
                                witness.NarrowEntries = static_cast<uint32_t>(narrowEntrySites.size());
                                witness.WideEntries = static_cast<uint32_t>(wideEntrySites.size());
                                witness.IndexOnly = indexOnlyShapeCandidate && wideEntrySites.empty();
                                witness.Objects.reserve(samples.size());
                                witness.Evidence.reserve(samples.size() + wideEntrySites.size());
                                for (const ProvisionalNameSample &sample : samples)
                                {
                                    const size_t chunkIndex = store.Fixed
                                                                  ? 0
                                                                  : static_cast<size_t>(sample.ObjectIndex /
                                                                                        header.ElementsPerChunk);
                                    const int32_t within = store.Fixed
                                                               ? sample.ObjectIndex
                                                               : sample.ObjectIndex % header.ElementsPerChunk;
                                    if (chunkIndex >= store.Chunks.size())
                                    {
                                        searchComplete = false;
                                        witness.Objects.clear();
                                        break;
                                    }
                                    const auto item = AddOffset(store.Chunks[chunkIndex],
                                                                static_cast<int64_t>(within) * store.Layout.Stride);
                                    if (!item)
                                    {
                                        searchComplete = false;
                                        witness.Objects.clear();
                                        break;
                                    }
                                    witness.Objects.push_back({sample.Object, *item, sample.NameAddress,
                                                               sample.Name.Entry, sample.ObjectIndex,
                                                               store.Layout.IndexOffset, sample.RawIndex,
                                                               sample.Name.Block, sample.Name.Wide,
                                                               sample.Name.Text});
                                    witness.Evidence.push_back({EvidenceKind::ObjectNameIndexWitness,
                                                                sample.NameAddress,
                                                                static_cast<uint32_t>(sample.RawIndex)});
                                    if (sample.Name.Wide)
                                        witness.Evidence.push_back({EvidenceKind::NameWidthDataWitness,
                                                                    sample.Name.Entry, wideMask});
                                }
                                if (witness.Objects.size() != samples.size())
                                {
                                    ++diagnostics.WitnessConstructionFailures;
                                    continue;
                                }
                                witness.FreshConfirmed = true;
                                witnesses.push_back(std::move(witness));
                                ++diagnostics.WitnessesAccepted;
                                diagnostics.IndexOnlyWitnessesAccepted +=
                                    indexOnlyShapeCandidate && wideEntrySites.empty();
                            }
                        }
                    }
                }
            }
            if (memory.Exhausted())
            {
                ++diagnostics.SearchReadBudgetAborts;
                searchComplete = false;
            }
            if (memory.AddressSpaceGeneration() != generation)
            {
                ++diagnostics.SearchGenerationChanges;
                searchComplete = false;
            }
            std::vector<NamePoolWitness> uniqueWitnesses;
            for (NamePoolWitness &witness : witnesses)
            {
                const auto existing = std::find_if(uniqueWitnesses.begin(), uniqueWitnesses.end(),
                                                   [&](const NamePoolWitness &other)
                                                   {
                                                       return other.ContractIndex == witness.ContractIndex &&
                                                              other.Root == witness.Root &&
                                                              other.Fields == witness.Fields &&
                                                              other.Decoder.Family == witness.Decoder.Family &&
                                                              other.Decoder.Key == witness.Decoder.Key &&
                                                              other.UObjectNameOffset == witness.UObjectNameOffset;
                                                   });
                if (existing == uniqueWitnesses.end())
                    uniqueWitnesses.push_back(std::move(witness));
            }
            ambiguous = ambiguous || uniqueWitnesses.size() > 1;
            return uniqueWitnesses;
        }

        UObjectLayoutContract CalibrateUObject(const LimitedMemoryView &memory, NameResolver &names,
                                               const StoreObservation &store, const HeaderCandidate &header,
                                               const ScanStats &full, bool objectStoreValidated, ObjectSeedEvidence &seed,
                                               const ObjectContractScanOptions &options,
                                               size_t &remainingFieldReads,
                                               std::span<const NameValidation> nameValidations,
                                               size_t &remainingNamePoolWitnessCandidates,
                                               std::vector<NamePoolWitness> &namePoolWitnesses,
                                               bool &namePoolWitnessSearchComplete,
                                               bool &namePoolWitnessAmbiguous,
                                               NamePoolWitnessDiagnostics &namePoolWitnessDiagnostics)
        {
            using Snapshot = ObjectFieldProbe::Snapshot;
            UObjectLayoutContract contract;
            contract.ObjectRoot = header.Root;
            ObjectFieldProbe fields(memory, remainingFieldReads);
            contract.State = ContractState::Observed;
            contract.UObject.InternalIndex = store.Layout.IndexOffset;
            seed.IndexOffset = store.Layout.IndexOffset;
            seed.IndexHits = static_cast<uint32_t>(full.Samples.size());
            seed.Calibrated = true;
            seed.SampleCount = static_cast<uint32_t>(full.Samples.size());
            seed.SampleValidTotal = full.Valid;
            if (!full.Samples.empty())
            {
                seed.SampleMinIndex = full.Samples.front().Index;
                seed.SampleMaxIndex = full.Samples.back().Index;
            }
            seed.CalibrationDetail = "samples=" + std::to_string(full.Samples.size());
            if (full.Samples.empty())
                return contract;

            Snapshot structuralSnapshot;
            const auto readPointerField = [&](std::optional<uintptr_t> address, uintptr_t &value)
            { return fields.Read(address, &value, sizeof(value)); };
            const auto readIndexField = [&](std::optional<uintptr_t> address, int32_t &value)
            { return fields.Read(address, &value, sizeof(value)); };
            std::optional<ProvisionalPoolReader> provisionalNames;
            const auto readName = [&](uintptr_t object, int32_t offset, std::string &out)
            {
                int32_t raw = -1;
                if (!readIndexField(AddOffset(object, offset), raw))
                    return false;
                if (names.Resolve(raw, out))
                    return !out.empty();
                ProvisionalPoolName provisional;
                if (!provisionalNames || !provisionalNames->Resolve(raw, provisional))
                    return false;
                out = std::move(provisional.Text);
                return !out.empty();
            };
            fields.BeginCandidate();
            std::vector<OffsetStat> nameStats;
            if (names.Available())
            {
                for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x70; offset += 4)
                {
                    if (Overlaps(offset, 4, store.Layout.IndexOffset, 4))
                        continue;
                    OffsetStat stat;
                    stat.Offset = offset;
                    std::vector<std::string> unique;
                    for (const ObjectSample &sample : full.Samples)
                    {
                        std::string name;
                        if (!readName(sample.Address, offset, name))
                            continue;
                        ++stat.Hits;
                        if (std::find(unique.begin(), unique.end(), name) == unique.end())
                            unique.push_back(std::move(name));
                    }
                    stat.Primary = static_cast<uint32_t>(unique.size());
                    stat.Secondary = stat.Hits;
                    if (stat.Hits > 0)
                        nameStats.push_back(stat);
                }
                const OffsetSelection selected = SelectOffset(std::move(nameStats), 8);
                if (selected.Found)
                {
                    seed.NameOffset = selected.Value.Offset;
                    seed.NameHits = selected.Value.Hits;
                    seed.NameUnique = selected.Value.Primary;
                    if (!selected.Ambiguous)
                        contract.UObject.Name = selected.Value.Offset;
                    else
                        contract.State = ContractState::Ambiguous;
                }
            }
            {
                bool searchComplete = true;
                bool ambiguous = false;
                std::vector<NamePoolWitness> witnesses = FindProvisionalNamePoolWitnesses(
                    memory, store, header, full, objectStoreValidated, nameValidations, remainingNamePoolWitnessCandidates,
                    searchComplete, ambiguous, namePoolWitnessDiagnostics);
                namePoolWitnessSearchComplete = namePoolWitnessSearchComplete && searchComplete;
                namePoolWitnessAmbiguous = namePoolWitnessAmbiguous || ambiguous;
                if (witnesses.size() == 1)
                {
                    const NamePoolWitness &witness = witnesses.front();
                    const auto validation = std::find_if(nameValidations.begin(), nameValidations.end(),
                                                         [&](const NameValidation &item)
                                                         { return item.ContractIndex == witness.ContractIndex &&
                                                                  item.Root == witness.Root && item.ProvisionalPool.has_value(); });
                    if (validation != nameValidations.end())
                    {
                        if (contract.UObject.Name >= 0 && contract.UObject.Name != witness.UObjectNameOffset)
                        {
                            ++namePoolWitnessDiagnostics.UObjectNameConflicts;
                            contract.State = ContractState::Ambiguous;
                            namePoolWitnessAmbiguous = true;
                        }
                        else
                        {
                            provisionalNames.emplace(memory, *validation, witness.Fields, witness.Decoder);
                            contract.UObject.Name = witness.UObjectNameOffset;
                            seed.NameOffset = witness.UObjectNameOffset;
                            seed.NameHits = witness.NamesResolved;
                            seed.NameUnique = witness.UniqueNames;
                            namePoolWitnesses.push_back(witness);
                        }
                    }
                    else
                    {
                        ++namePoolWitnessDiagnostics.ValidationLookupMisses;
                        namePoolWitnessSearchComplete = false;
                    }
                }
                else if (witnesses.size() > 1)
                {
                    ++namePoolWitnessDiagnostics.MultipleWitnessCalibrations;
                    contract.State = ContractState::Ambiguous;
                }
            }

            const bool nameSearchIncomplete = fields.CandidateFailures() != 0 || fields.BudgetExhausted() ||
                                              !namePoolWitnessSearchComplete;
            fields.MergeSnapshot(structuralSnapshot, fields.CurrentSnapshot());
            const auto storedObject = [&](uintptr_t object) -> bool
            {
                if (object == 0 || (object & (sizeof(uintptr_t) - 1)) != 0 ||
                    memory.IsExecutable(object, sizeof(uintptr_t)))
                    return false;
                const auto indexAddress = AddOffset(object, store.Layout.IndexOffset);
                int32_t storedIndex = -1;
                if (!readIndexField(indexAddress, storedIndex) || storedIndex < 0 || storedIndex >= header.Count)
                    return false;
                const size_t chunkIndex = store.Fixed
                                              ? 0
                                              : static_cast<size_t>(storedIndex / header.ElementsPerChunk);
                const int32_t within = store.Fixed ? storedIndex : storedIndex % header.ElementsPerChunk;
                if (chunkIndex >= (store.Fixed ? 1 : static_cast<size_t>(header.NumChunks)))
                    return false;
                const auto item = AddOffset(store.Chunks[chunkIndex], static_cast<int64_t>(within) * store.Layout.Stride);
                uintptr_t rawObject = 0;
                uintptr_t vtable = 0;
                uintptr_t function = 0;
                return readPointerField(item, rawObject) && rawObject == object &&
                       readPointerField(AddOffset(object, 0), vtable) && vtable != 0 &&
                       readPointerField(vtable, function) && function != 0 &&
                       memory.IsExecutable(function, sizeof(uintptr_t));
            };

            const auto classMetaFor = [&](uintptr_t classObject, int32_t offset,
                                          uint32_t &cycles, uint32_t &fixedPoints,
                                          bool &depthLimitHit) -> std::optional<uintptr_t>
            {
                std::unordered_set<uintptr_t> visited;
                uintptr_t current = classObject;
                for (size_t depth = 0; depth < options.MaxClassDepth; ++depth)
                {
                    if (!visited.insert(current).second)
                    {
                        ++cycles;
                        return std::nullopt;
                    }
                    uintptr_t next = 0;
                    if (!readPointerField(AddOffset(current, offset), next) || next == 0 || !storedObject(next))
                        return std::nullopt;
                    if (next == current)
                    {
                        ++fixedPoints;
                        return current;
                    }
                    current = next;
                }
                ++seed.FieldDepthLimitHits;
                depthLimitHit = true;
                return std::nullopt;
            };

            fields.BeginCandidate();
            uintptr_t storage = 0;
            int32_t count = 0;
            int32_t capacity = 0;
            bool baseComplete = readPointerField(header.ObjectsAddress, storage) && storage == store.Root &&
                                readIndexField(header.CountAddress, count) && count == header.Count &&
                                readIndexField(header.MaxElementsAddress, capacity) && capacity == header.MaxElements;
            if (!store.Fixed)
            {
                int32_t chunks = 0;
                int32_t maxChunks = 0;
                baseComplete = readIndexField(header.NumChunksAddress, chunks) && chunks == header.NumChunks &&
                               readIndexField(header.MaxChunksAddress, maxChunks) && maxChunks == header.MaxChunks &&
                               baseComplete;
                for (size_t index = 0; index < static_cast<size_t>(header.NumChunks); ++index)
                {
                    uintptr_t chunk = 0;
                    const auto slot = AddOffset(store.Root, static_cast<int64_t>(index) * sizeof(uintptr_t));
                    baseComplete = readPointerField(slot, chunk) && chunk == store.Chunks[index] && baseComplete;
                }
            }
            seed.IndexHits = 0;
            for (const ObjectSample &sample : full.Samples)
            {
                int32_t index = -1;
                if (storedObject(sample.Address) &&
                    readIndexField(AddOffset(sample.Address, store.Layout.IndexOffset), index) && index == sample.Index)
                    ++seed.IndexHits;
                else
                    baseComplete = false;
            }
            baseComplete = baseComplete && fields.CandidateFailures() == 0;
            fields.MergeSnapshot(structuralSnapshot, fields.CurrentSnapshot());

            struct ClassCandidate
            {
                OffsetStat Stats;
                uintptr_t MetaClass = 0;
                uint32_t Cycles = 0;
                uint32_t FixedPoints = 0;
                uint32_t UnresolvedSamples = 0;
                bool DepthLimit = false;
                std::vector<uintptr_t> Targets;
                std::vector<std::string> Names;
            };
            std::vector<ClassCandidate> classCandidates;
            uint32_t classCycleRejections = 0;
            bool classSearchIncomplete = false;
            uintptr_t selectedMetaClass = 0;
            const size_t minimumClassHits = std::max<size_t>(8, full.Samples.size());
            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x70;
                 offset += static_cast<int32_t>(sizeof(uintptr_t)))
            {
                if (Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), store.Layout.IndexOffset, 4) ||
                    (contract.UObject.Name >= 0 &&
                     Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), contract.UObject.Name, 8)))
                    continue;
                ClassCandidate candidate;
                candidate.Stats.Offset = offset;
                fields.BeginCandidate();
                std::vector<uintptr_t> metaClasses;
                for (const ObjectSample &sample : full.Samples)
                {
                    const uint32_t failuresBefore = fields.Failures();
                    const uint32_t depthsBefore = seed.FieldDepthLimitHits;
                    uintptr_t classObject = 0;
                    std::optional<uintptr_t> metaClass;
                    if (readPointerField(AddOffset(sample.Address, offset), classObject) && storedObject(classObject))
                        metaClass = classMetaFor(classObject, offset, candidate.Cycles,
                                                 candidate.FixedPoints, candidate.DepthLimit);
                    if (!metaClass)
                    {
                        if (fields.Failures() != failuresBefore || seed.FieldDepthLimitHits != depthsBefore ||
                            fields.BudgetExhausted())
                            ++candidate.UnresolvedSamples;
                        continue;
                    }
                    ++candidate.Stats.Hits;
                    if (std::find(candidate.Targets.begin(), candidate.Targets.end(), classObject) == candidate.Targets.end())
                        candidate.Targets.push_back(classObject);
                    if (std::find(metaClasses.begin(), metaClasses.end(), *metaClass) == metaClasses.end())
                        metaClasses.push_back(*metaClass);
                    if (contract.UObject.Name >= 0)
                    {
                        std::string className;
                        if (readName(classObject, contract.UObject.Name, className) &&
                            std::find(candidate.Names.begin(), candidate.Names.end(), className) == candidate.Names.end())
                            candidate.Names.push_back(std::move(className));
                    }
                }
                fields.MergeSnapshot(structuralSnapshot, fields.CurrentSnapshot());
                candidate.Stats.Primary = candidate.Stats.Hits;
                candidate.Stats.Secondary = static_cast<uint32_t>(candidate.Targets.size());
                candidate.Stats.Tertiary = candidate.FixedPoints;
                candidate.Stats.Quaternary = static_cast<uint32_t>(metaClasses.size());
                classCycleRejections += candidate.Cycles;
                classSearchIncomplete = classSearchIncomplete ||
                                        (candidate.Stats.Hits >= 8 && candidate.DepthLimit) ||
                                        (candidate.Cycles == 0 && metaClasses.size() <= 1 && candidate.UnresolvedSamples != 0 &&
                                         candidate.Stats.Hits + candidate.UnresolvedSamples >= minimumClassHits);
                if (candidate.Stats.Hits >= minimumClassHits && candidate.Targets.size() >= 2 &&
                    candidate.FixedPoints == candidate.Stats.Hits && metaClasses.size() == 1 &&
                    candidate.Cycles == 0 && candidate.UnresolvedSamples == 0 && !candidate.DepthLimit)
                {
                    candidate.MetaClass = metaClasses.front();
                    classCandidates.push_back(std::move(candidate));
                }
                if (fields.BudgetExhausted())
                    break;
            }
            seed.ClassCandidates = static_cast<uint32_t>(classCandidates.size());
            seed.ClassCycleRejections = classCycleRejections;
            if (classCandidates.size() == 1 && !fields.BudgetExhausted() && !classSearchIncomplete)
            {
                const ClassCandidate &selected = classCandidates.front();
                contract.UObject.Class = selected.Stats.Offset;
                selectedMetaClass = selected.MetaClass;
                seed.ClassOffset = selected.Stats.Offset;
                seed.ClassHits = selected.Stats.Hits;
                seed.ClassTargets = static_cast<uint32_t>(selected.Targets.size());
                seed.ClassFixedPoints = selected.FixedPoints;
                seed.ClassMetaClasses = selected.Stats.Quaternary;
                seed.ClassCycles = selected.Cycles;
                seed.ClassUnique = static_cast<uint32_t>(selected.Names.size());
            }
            else if (classCandidates.size() > 1)
            {
                contract.State = ContractState::Ambiguous;
            }

            const auto objectHasClassIdentity = [&](uintptr_t object, uint32_t &cycles,
                                                    bool &depthLimit) -> bool
            {
                if (contract.UObject.Class < 0)
                    return false;
                uintptr_t classObject = 0;
                if (!readPointerField(AddOffset(object, contract.UObject.Class), classObject) ||
                    !storedObject(classObject))
                    return false;
                uint32_t fixedPoints = 0;
                const auto metaClass = classMetaFor(classObject, contract.UObject.Class, cycles,
                                                    fixedPoints, depthLimit);
                return metaClass && cycles == 0 && *metaClass == selectedMetaClass;
            };

            const auto outerTerminates = [&](uintptr_t start, int32_t offset,
                                             uint32_t &cycles, bool &depthLimit,
                                             uint32_t &terminated, uintptr_t &terminalClass) -> bool
            {
                std::unordered_set<uintptr_t> visited;
                uintptr_t current = start;
                for (size_t depth = 0; depth < options.MaxOuterDepth; ++depth)
                {
                    if (!visited.insert(current).second)
                    {
                        ++cycles;
                        return false;
                    }
                    uint32_t classCycles = 0;
                    if (!storedObject(current) || !objectHasClassIdentity(current, classCycles, depthLimit))
                    {
                        cycles += classCycles;
                        return false;
                    }
                    cycles += classCycles;
                    uintptr_t next = 0;
                    if (!readPointerField(AddOffset(current, offset), next))
                        return false;
                    if (next == 0)
                    {
                        if (!readPointerField(AddOffset(current, contract.UObject.Class), terminalClass))
                            return false;
                        ++terminated;
                        return true;
                    }
                    if (next == current)
                    {
                        ++cycles;
                        return false;
                    }
                    if (!storedObject(next))
                        return false;
                    current = next;
                }
                ++seed.FieldDepthLimitHits;
                depthLimit = true;
                return false;
            };

            const auto directClassOf = [&](uintptr_t object, uintptr_t &classObject)
            {
                uint32_t cycles = 0;
                bool depthLimit = false;
                return storedObject(object) && objectHasClassIdentity(object, cycles, depthLimit) &&
                       readPointerField(AddOffset(object, contract.UObject.Class), classObject);
            };
            std::vector<uintptr_t> typeWitnesses;
            bool typeSearchIncomplete = false;
            fields.BeginCandidate();
            if (contract.UObject.Class >= 0)
            {
                for (const uintptr_t target : classCandidates.front().Targets)
                {
                    uintptr_t directClass = 0;
                    if (!readPointerField(AddOffset(target, contract.UObject.Class), directClass))
                        typeSearchIncomplete = true;
                    else if (directClass == selectedMetaClass)
                        typeWitnesses.push_back(target);
                }
                if (std::find(typeWitnesses.begin(), typeWitnesses.end(), selectedMetaClass) == typeWitnesses.end())
                {
                    uintptr_t directClass = 0;
                    if (!readPointerField(AddOffset(selectedMetaClass, contract.UObject.Class), directClass))
                        typeSearchIncomplete = true;
                    else if (directClass == selectedMetaClass)
                        typeWitnesses.push_back(selectedMetaClass);
                }
            }
            fields.MergeSnapshot(structuralSnapshot, fields.CurrentSnapshot());

            struct OuterCandidate
            {
                ObjectOuterCandidateEvidence Evidence;
                uint32_t Named = 0;
                bool DepthLimit = false;
                std::vector<uintptr_t> TerminalClasses;
                std::vector<uintptr_t> TypeTerminalClasses;
            };
            // 类型对象的外层链终止于 Package，终点类自身也须落入同族容器
            // 共同终点允许嵌套包，不把缺少 package-like witness 当成语义反证
            const auto confirmPackageLike = [&](OuterCandidate &candidate)
            {
                auto &evidence = candidate.Evidence;
                uintptr_t ownerClass = 0;
                bool consistent = true;
                for (const uintptr_t type : typeWitnesses)
                {
                    uintptr_t owner = 0;
                    uintptr_t terminalClass = 0;
                    uint32_t cycles = 0;
                    uint32_t terminated = 0;
                    if (!readPointerField(AddOffset(type, evidence.Offset), owner) ||
                        !outerTerminates(type, evidence.Offset, cycles, candidate.DepthLimit,
                                         terminated, terminalClass))
                    {
                        ++evidence.Unresolved;
                        consistent = false;
                        continue;
                    }
                    candidate.TypeTerminalClasses.push_back(terminalClass);
                    if (owner == 0 || terminalClass == selectedMetaClass)
                    {
                        consistent = false;
                        continue;
                    }
                    ++evidence.TypeWitnesses;
                    if (ownerClass == 0)
                        ownerClass = terminalClass;
                    else if (ownerClass != terminalClass)
                        consistent = false;
                }
                if (!consistent || typeSearchIncomplete || evidence.TypeWitnesses < 2)
                    return;
                uintptr_t directClass = 0;
                uintptr_t owner = 0;
                uintptr_t containerClass = 0;
                uintptr_t next = 0;
                const uint32_t failuresBefore = fields.Failures();
                const uint32_t depthsBefore = seed.FieldDepthLimitHits;
                if (directClassOf(ownerClass, directClass) && directClass == selectedMetaClass &&
                    readPointerField(AddOffset(ownerClass, evidence.Offset), owner) && owner != 0 &&
                    directClassOf(owner, containerClass) && containerClass == ownerClass &&
                    readPointerField(AddOffset(owner, evidence.Offset), next) && next == 0)
                {
                    evidence.OwnerClass = ownerClass;
                    evidence.PackageLikeConfirmed = true;
                }
                else if (fields.Failures() != failuresBefore || seed.FieldDepthLimitHits != depthsBefore ||
                         fields.BudgetExhausted())
                {
                    ++evidence.Unresolved;
                }
            };
            std::vector<OuterCandidate> outerCandidates;
            bool outerSearchIncomplete = typeSearchIncomplete;
            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t));
                 contract.UObject.Class >= 0 && offset <= 0x80;
                 offset += static_cast<int32_t>(sizeof(uintptr_t)))
            {
                if (Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), store.Layout.IndexOffset, 4) ||
                    Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), contract.UObject.Class,
                             static_cast<int32_t>(sizeof(uintptr_t))) ||
                    (contract.UObject.Name >= 0 &&
                     Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), contract.UObject.Name, 8)))
                    continue;
                OuterCandidate candidate;
                auto &evidence = candidate.Evidence;
                evidence.Offset = offset;
                fields.BeginCandidate();
                std::vector<uintptr_t> uniqueOuters;
                for (const ObjectSample &sample : full.Samples)
                {
                    const uint32_t failuresBefore = fields.Failures();
                    const uint32_t depthsBefore = seed.FieldDepthLimitHits;
                    uint32_t classCycles = 0;
                    uintptr_t outer = 0;
                    uintptr_t terminalClass = 0;
                    const bool valid = objectHasClassIdentity(sample.Address, classCycles, candidate.DepthLimit) &&
                                       readPointerField(AddOffset(sample.Address, offset), outer) &&
                                       (outer == 0
                                            ? readPointerField(AddOffset(sample.Address, contract.UObject.Class), terminalClass)
                                            : outerTerminates(outer, offset, evidence.Cycles, candidate.DepthLimit,
                                                              evidence.Terminated, terminalClass));
                    evidence.Cycles += classCycles;
                    if (!valid)
                    {
                        if (fields.Failures() != failuresBefore || seed.FieldDepthLimitHits != depthsBefore ||
                            fields.BudgetExhausted())
                            ++evidence.Unresolved;
                        else
                            ++evidence.Contradictions;
                        continue;
                    }
                    candidate.TerminalClasses.push_back(terminalClass);
                    if (outer == 0)
                    {
                        ++evidence.Nulls;
                        continue;
                    }
                    ++evidence.Hits;
                    if (std::find(uniqueOuters.begin(), uniqueOuters.end(), outer) == uniqueOuters.end())
                        uniqueOuters.push_back(outer);
                    if (contract.UObject.Name >= 0)
                    {
                        std::string outerName;
                        if (readName(outer, contract.UObject.Name, outerName))
                            ++candidate.Named;
                    }
                }
                evidence.Targets = static_cast<uint32_t>(uniqueOuters.size());
                evidence.Shape = evidence.Hits >= 8 && evidence.Terminated == evidence.Hits &&
                                 evidence.Cycles == 0 && evidence.Unresolved == 0 &&
                                 evidence.Contradictions == 0 && !candidate.DepthLimit;
                if (evidence.Shape)
                    confirmPackageLike(candidate);
                fields.MergeSnapshot(structuralSnapshot, fields.CurrentSnapshot());
                seed.OuterCycleRejections += evidence.Cycles;
                outerCandidates.push_back(std::move(candidate));
                if (fields.BudgetExhausted())
                    break;
            }
            uintptr_t ownerClassConsensus = 0;
            bool ownerClassAmbiguous = false;
            for (const OuterCandidate &candidate : outerCandidates)
            {
                const auto &evidence = candidate.Evidence;
                if (!evidence.PackageLikeConfirmed)
                    continue;
                if (ownerClassConsensus == 0)
                    ownerClassConsensus = evidence.OwnerClass;
                else if (ownerClassConsensus != evidence.OwnerClass)
                    ownerClassAmbiguous = true;
            }
            const OuterCandidate *selectedOuter = nullptr;
            for (OuterCandidate &candidate : outerCandidates)
            {
                auto &evidence = candidate.Evidence;
                if (ownerClassConsensus != 0 && !ownerClassAmbiguous)
                {
                    // 只有 Package 可无外层，共同 owner 类让继承链、子节点及 CDO 的反例可被交叉验证
                    evidence.RelationContradicted =
                        std::any_of(candidate.TerminalClasses.begin(), candidate.TerminalClasses.end(),
                                    [&](uintptr_t value)
                                    { return value != ownerClassConsensus; }) ||
                        std::any_of(candidate.TypeTerminalClasses.begin(), candidate.TypeTerminalClasses.end(),
                                    [&](uintptr_t value)
                                    { return value != ownerClassConsensus; });
                }
                const bool potential = evidence.Contradictions == 0 && evidence.Cycles == 0 &&
                                       evidence.Hits + evidence.Unresolved >= 8 && !evidence.RelationContradicted;
                outerSearchIncomplete = outerSearchIncomplete || (potential && evidence.Unresolved != 0);
                if (evidence.Shape && !evidence.RelationContradicted)
                {
                    ++seed.OuterCandidates;
                    selectedOuter = &candidate;
                }
                seed.OuterEvidence.push_back(evidence);
            }
            if (seed.OuterCandidates == 1 && selectedOuter->Evidence.PackageLikeConfirmed &&
                !ownerClassAmbiguous && !fields.BudgetExhausted() && !outerSearchIncomplete)
            {
                const auto &selected = selectedOuter->Evidence;
                contract.UObject.Outer = selected.Offset;
                seed.OuterOffset = selected.Offset;
                seed.OuterHits = selected.Hits;
                seed.OuterUnique = selected.Targets;
                seed.OuterNamed = selectedOuter->Named;
                seed.OuterTerminated = selected.Terminated;
                seed.OuterCycles = selected.Cycles;
            }
            else if (seed.OuterCandidates > 1 || ownerClassAmbiguous)
            {
                contract.State = ContractState::Ambiguous;
            }

            const bool fieldsStable = fields.Validate(structuralSnapshot);
            remainingFieldReads -= fields.Reads();
            seed.FieldReads = fields.Reads();
            seed.FieldReadFailures = fields.Failures();
            seed.FieldSnapshotChanges = fields.Changes();
            seed.FieldBudgetExhausted = fields.BudgetExhausted();
            seed.FieldSearchComplete = baseComplete && fieldsStable && !nameSearchIncomplete &&
                                       !classSearchIncomplete && !outerSearchIncomplete;
            seed.FieldEvidenceComplete = seed.FieldSearchComplete && contract.UObject.StructuralComplete();
            seed.CalibrationDetail += " name_search_incomplete=" + std::to_string(nameSearchIncomplete) +
                                      " class_search_incomplete=" + std::to_string(classSearchIncomplete) +
                                      " outer_search_incomplete=" + std::to_string(outerSearchIncomplete);
            for (const ClassCandidate &candidate : classCandidates)
                seed.CalibrationDetail += " class_candidate=" + std::to_string(candidate.Stats.Offset);
            for (const OuterCandidate &candidate : outerCandidates)
            {
                if (candidate.Evidence.Shape)
                    seed.CalibrationDetail += " outer_candidate=" + std::to_string(candidate.Evidence.Offset);
            }
            seed.CalibrationDetail += " owner_class_consensus=" + std::to_string(ownerClassConsensus) +
                                      " owner_class_ambiguous=" + std::to_string(ownerClassAmbiguous);

            if (contract.State == ContractState::Observed && contract.UObject.Complete())
            {
                const bool classUsable = seed.ClassHits >= 8 && seed.ClassTargets >= 2 &&
                                         seed.ClassFixedPoints == seed.ClassHits && seed.ClassMetaClasses == 1;
                const bool outerUsable = seed.OuterHits >= 8 && seed.OuterTerminated == seed.OuterHits &&
                                         selectedOuter && selectedOuter->Evidence.PackageLikeConfirmed;
                const bool nameUsable = seed.NameHits >= 8 && seed.NameUnique >= 4 &&
                                        seed.ClassUnique >= 2 && seed.OuterNamed >= 3;
                if (classUsable && outerUsable && seed.FieldEvidenceComplete && names.Available() && nameUsable)
                    contract.State = ContractState::Validated;
            }
            return contract;
        }

        ObjectSeedEvidence MakeSeedEvidence(const StoreObservation &store,
                                            const HeaderCandidate &header, const ScanStats &full)
        {
            ObjectSeedEvidence seed;
            seed.Root = store.Root;
            seed.Storage = store.Chunks.front();
            seed.DeclaredCount = header.Count;
            seed.CountOffset = header.CountOffset;
            seed.ItemStride = store.Layout.Stride;
            seed.ItemIndexOffset = store.Layout.IndexOffset;
            seed.PrefixValid = static_cast<uint32_t>(store.Prefix.Valid);
            seed.PrefixTested = static_cast<uint32_t>(store.Prefix.Tested);
            seed.ChunkTable = !store.Fixed;
            seed.ChunkCount = store.Fixed ? 1 : header.NumChunks;
            seed.ElementsPerChunk = store.Fixed ? 0 : header.ElementsPerChunk;
            seed.ChunkValid = full.ChunkValid;
            seed.ChunkEmpty = full.ChunkEmpty;
            seed.ChunkInvalid = full.ChunkInvalid;
            seed.ChunkLastValid = full.ChunkLastValid;
            seed.DerivedCount = full.DerivedCount;
            seed.HeaderFound = true;
            seed.HeaderRoot = header.Root;
            seed.HeaderObjectsOffset = header.ObjectsOffset;
            seed.HeaderCountOffset = header.CountOffset;
            seed.HeaderMaxChunksOffset = header.MaxChunksOffset;
            seed.HeaderNumChunksOffset = header.NumChunksOffset;
            seed.HeaderMaxElementsOffset = header.MaxElementsOffset;
            seed.HeaderCount = header.Count;
            seed.HeaderMaxElements = header.MaxElements;
            seed.HeaderChunks = header.NumChunks;
            return seed;
        }

        using HeaderOutcomeCounts = std::array<uint64_t, static_cast<size_t>(ObjectHeaderOutcome::ReadIncomplete) + 1>;

        struct StoreWork
        {
            StoreObservation Store;
            std::vector<HeaderWindowSnapshot> Windows;
            std::vector<HeaderCandidate> Headers;
            std::vector<size_t> Mappings;
            ObjectStoreEvidence Evidence;
            bool Complete = true;
        };

        struct StorageMapping
        {
            StorageMappingKey Key;
            int32_t PlannedCapacity = 0;
            size_t OwnerStore = 0;
            FullScanOutcome Scan;
        };

        std::string SummarizeHeaderOutcomes(const HeaderOutcomeCounts &outcomes)
        {
            std::string summary;
            const auto append = [&](ObjectHeaderOutcome outcome)
            {
                const uint64_t count = outcomes[static_cast<size_t>(outcome)];
                if (count == 0)
                    return;
                if (!summary.empty())
                    summary += " ";
                summary += ObjectHeaderOutcomeName(outcome);
                summary += "=" + std::to_string(count);
            };
            append(ObjectHeaderOutcome::Validated);
            append(ObjectHeaderOutcome::DerivedExceedsCount);
            append(ObjectHeaderOutcome::FullScanRejected);
            append(ObjectHeaderOutcome::BudgetStarved);
            append(ObjectHeaderOutcome::CountUnreadable);
            append(ObjectHeaderOutcome::BoundaryChanged);
            append(ObjectHeaderOutcome::CapacityContradicted);
            append(ObjectHeaderOutcome::FieldIdentityUnproven);
            append(ObjectHeaderOutcome::ReadIncomplete);
            if (summary.empty())
                summary = "unevaluated";
            return summary;
        }

        struct DiscoveredRoot
        {
            uintptr_t Target = 0;
            bool ChunkLike = false;
            bool FixedLike = false;
            std::vector<uintptr_t> References;
        };

        bool ClassifyStorageRoot(const MemoryView &memory, uintptr_t target,
                                 bool &chunkLike, bool &fixedLike)
        {
            uintptr_t first = 0;
            if (!ReadPointer(memory, target, first) || first < 0x10000)
                return false;
            fixedLike = IsLikelyObject(memory, first);
            if (!fixedLike && memory.IsReadable(first, sizeof(uintptr_t)) &&
                !memory.IsExecutable(first, sizeof(uintptr_t)))
            {
                // chunk table 的首项是 chunk，chunk 的首项才是 UObject；fixed 数组则直接以 UObject 项开始。
                uintptr_t firstItem = 0;
                chunkLike = ReadPointer(memory, first, firstItem) && IsLikelyObject(memory, firstItem);
            }
            return chunkLike || fixedLike;
        }
    } // namespace

    ObjectContractScanResult ScanObjectContracts(const ImageModel &image, const NameStoreView &nameStore,
                                                 const NameTextCodec &nameDecoder,
                                                 const ObjectContractScanOptions &options)
    {
        return ScanObjectContracts(image, nameStore, nameDecoder, options, std::span<const NameValidation>{});
    }

    ObjectContractScanResult ScanObjectContracts(const ImageModel &image, const NameStoreView &nameStore,
                                                 const NameTextCodec &nameDecoder,
                                                 const ObjectContractScanOptions &options,
                                                 std::span<const NameValidation> nameValidations)
    {
        ObjectContractScanResult result;
        if (!image.IsValid())
        {
            result.Error = "image-invalid";
            return result;
        }
        if (options.MaxChunkPointers == 0 || options.MaxChunkPointers > static_cast<size_t>(INT32_MAX))
        {
            result.Error = "invalid-chunk-pointer-budget";
            return result;
        }
        LimitedMemoryView memory(image.Memory(), options.MaxReadOperations);
        const uint64_t addressSpaceGeneration = memory.AddressSpaceGeneration();
        const size_t maxSamples = std::min<size_t>(options.MaxSamples, 4096);
        const size_t prefixItems = std::min<size_t>(options.PrefixItems, 4096);
        result.ResourceLimitReached = maxSamples != options.MaxSamples || prefixItems != options.PrefixItems;
        NameResolver names(memory, nameStore, nameDecoder);
        std::vector<DiscoveredRoot> roots;
        std::unordered_map<uintptr_t, size_t> rootIndices;
        std::unordered_set<uintptr_t> rejectedRoots;
        std::vector<uint8_t> buffer(kReadChunkBytes);
        uint64_t requestedScanBytes = 0;
        bool discoveryStopped = false;
        for (const auto &segment : image.Module().segments)
        {
            if (!segment.readable || !segment.writable || segment.end <= segment.start)
                continue;
            const uint64_t bytes = segment.end - segment.start;
            result.PlannedBytes += std::min(bytes, UINT64_MAX - result.PlannedBytes);
        }
        for (const auto &segment : image.Module().segments)
        {
            if (!segment.readable || !segment.writable || segment.end <= segment.start)
                continue;
            const uint64_t segmentBytes = segment.end - segment.start;
            for (uint64_t offset = 0; offset < segmentBytes && requestedScanBytes < options.MaxScanBytes &&
                                      !discoveryStopped && !memory.Exhausted();)
            {
                const size_t wanted = static_cast<size_t>(std::min<uint64_t>(
                    {kReadChunkBytes, segmentBytes - offset, options.MaxScanBytes - requestedScanBytes}));
                if (wanted == 0)
                    break;
                requestedScanBytes += wanted;
                const auto address = offset <= INT64_MAX ? AddOffset(segment.start, static_cast<int64_t>(offset))
                                                         : std::nullopt;
                if (!address || !memory.ReadBytes(*address, buffer.data(), wanted).Ok())
                {
                    ++result.ScanReadFailures;
                    offset += wanted;
                    continue;
                }
                result.ScannedBytes += wanted;
                for (size_t position = 0; position + sizeof(uintptr_t) <= wanted; position += sizeof(uintptr_t))
                {
                    uintptr_t target = 0;
                    std::memcpy(&target, buffer.data() + position, sizeof(target));
                    if (target < 0x10000 || (target & (sizeof(uintptr_t) - 1)) != 0 ||
                        !memory.IsReadable(target, sizeof(uintptr_t)) ||
                        memory.IsExecutable(target, sizeof(uintptr_t)))
                        continue;
                    const auto slot = AddOffset(*address, static_cast<int64_t>(position));
                    if (!slot)
                        continue;
                    ++result.Candidates;
                    const auto existing = rootIndices.find(target);
                    if (existing != rootIndices.end())
                    {
                        if (result.RootReferences >= options.MaxRootReferences)
                        {
                            result.ResourceLimitReached = true;
                            discoveryStopped = true;
                            break;
                        }
                        roots[existing->second].References.push_back(*slot);
                        ++result.RootReferences;
                        continue;
                    }
                    if (rejectedRoots.contains(target))
                        continue;
                    if (rejectedRoots.size() >= options.MaxRootReferences ||
                        result.RootReferences >= options.MaxRootReferences)
                    {
                        result.ResourceLimitReached = true;
                        discoveryStopped = true;
                        break;
                    }
                    ++result.DiscoveredRoots;
                    bool chunkLike = false;
                    bool fixedLike = false;
                    if (!ClassifyStorageRoot(memory, target, chunkLike, fixedLike))
                    {
                        rejectedRoots.insert(target);
                        continue;
                    }
                    ++result.StorageRoots;
                    if (roots.size() >= options.MaxSeedRoots)
                    {
                        ++result.RootsSkipped;
                        rejectedRoots.insert(target);
                        continue;
                    }
                    rootIndices.emplace(target, roots.size());
                    roots.push_back({target, chunkLike, fixedLike, {*slot}});
                    ++result.RootReferences;
                }
                offset += wanted;
            }
        }
        result.BudgetExhausted = result.PlannedBytes > options.MaxScanBytes &&
                                 requestedScanBytes >= options.MaxScanBytes;
        std::sort(roots.begin(), roots.end(), [](const DiscoveredRoot &left, const DiscoveredRoot &right)
                  { return left.Target < right.Target; });

        uint64_t headerStepBudget = options.MaxHeaderSteps;
        uint64_t fullScanBytes = options.MaxFullScanBytes;
        uint64_t fullScanObjectChecks = options.MaxFullScanObjectChecks;
        size_t structuralFieldBudget = options.MaxStructuralFieldReads;
        std::vector<StoreWork> work;
        for (DiscoveredRoot &root : roots)
        {
            if (memory.Exhausted())
                break;
            if (work.size() >= options.MaxStores)
            {
                result.ResourceLimitReached = true;
                break;
            }
            ++result.SeedRootsProbed;
            std::sort(root.References.begin(), root.References.end());
            root.References.erase(std::unique(root.References.begin(), root.References.end()), root.References.end());
            std::vector<StoreObservation> stores;
            if (root.ChunkLike)
            {
                StoreProbeRejection rejection = StoreProbeRejection::None;
                if (auto chunked = ProbeChunkStore(memory, root.Target, root.References, prefixItems,
                                                   options.MaxChunkPointers, rejection))
                {
                    ++result.ChunkStores;
                    stores.push_back(std::move(*chunked));
                }
                else
                {
                    switch (rejection)
                    {
                    case StoreProbeRejection::NoStorage:
                        ++result.ChunkNoStorage;
                        break;
                    case StoreProbeRejection::LayoutUnresolved:
                        ++result.ChunkLayoutUnresolved;
                        break;
                    case StoreProbeRejection::PrefixFailed:
                        ++result.ChunkPrefixFailed;
                        break;
                    case StoreProbeRejection::None:
                        break;
                    }
                }
            }
            if (root.FixedLike)
            {
                StoreProbeRejection rejection = StoreProbeRejection::None;
                if (auto fixed = ProbeFixedStore(memory, root.Target, root.References, prefixItems, rejection))
                {
                    ++result.FixedStores;
                    stores.push_back(std::move(*fixed));
                }
                else
                {
                    switch (rejection)
                    {
                    case StoreProbeRejection::LayoutUnresolved:
                        ++result.FixedLayoutUnresolved;
                        break;
                    case StoreProbeRejection::PrefixFailed:
                        ++result.FixedPrefixFailed;
                        break;
                    case StoreProbeRejection::NoStorage:
                    case StoreProbeRejection::None:
                        break;
                    }
                }
            }

            for (StoreObservation &store : stores)
            {
                if (work.size() >= options.MaxStores)
                {
                    result.ResourceLimitReached = true;
                    break;
                }
                StoreWork item;
                item.Store = std::move(store);
                work.push_back(std::move(item));
                ++result.SeedCandidates;
            }
        }

        std::vector<StorageMapping> mappings;
        std::map<StorageMappingKey, size_t> mappingIndices;
        for (size_t storeIndex = 0; storeIndex < work.size(); ++storeIndex)
        {
            StoreWork &item = work[storeIndex];
            const StoreObservation &store = item.Store;
            ObjectStoreEvidence &evidence = item.Evidence;
            evidence.Root = store.Root;
            evidence.Fixed = store.Fixed;
            evidence.Order = storeIndex;
            evidence.ItemStride = store.Layout.Stride;
            evidence.ItemIndexOffset = store.Layout.IndexOffset;
            evidence.PrefixValid = static_cast<uint32_t>(store.Prefix.Valid);
            evidence.PrefixTested = static_cast<uint32_t>(store.Prefix.Tested);
            evidence.ChunkCount = static_cast<int32_t>(store.Chunks.size());
            evidence.ChunkPointers = store.Chunks;
            evidence.ReferenceCount = store.References.size();
            evidence.ReferenceSamples.assign(store.References.begin(), store.References.begin() +
                                                                           static_cast<ptrdiff_t>(std::min<size_t>(4, store.References.size())));
            item.Windows = CaptureHeaderWindows(memory, store, options.MaxHeaderWindows, result.HeaderWindows,
                                                item.Complete, result.ResourceLimitReached);
            bool stepExhausted = false;
            bool candidateLimitReached = false;
            const bool enumerated = EnumerateHeaders(store, item.Windows, headerStepBudget, stepExhausted,
                                                     options.MaxHeaderCandidates, candidateLimitReached, true,
                                                     [&](const HeaderCandidate &header)
                                                     {
                                                         item.Headers.push_back(header);
                                                         ++result.HeaderCandidates;
                                                         ++evidence.HeaderCount;
                                                         evidence.MaxHeaderCount = std::max(evidence.MaxHeaderCount, header.Count);
                                                         StorageMappingKey key = MappingKey(store, header);
                                                         auto found = mappingIndices.find(key);
                                                         if (found == mappingIndices.end())
                                                         {
                                                             if (mappings.size() >= options.MaxStorageMappings)
                                                             {
                                                                 result.ResourceLimitReached = true;
                                                                 return false;
                                                             }
                                                             const size_t index = mappings.size();
                                                             found = mappingIndices.emplace(key, index).first;
                                                             mappings.push_back({std::move(key), 0, storeIndex, {}});
                                                         }
                                                         const size_t index = found->second;
                                                         const int64_t capacity = store.Fixed ? header.MaxElements
                                                                                              : static_cast<int64_t>(header.NumChunks) * header.ElementsPerChunk;
                                                         if (capacity <= 0 || capacity > INT32_MAX)
                                                         {
                                                             result.ResourceLimitReached = true;
                                                             return false;
                                                         }
                                                         mappings[index].PlannedCapacity = std::max(mappings[index].PlannedCapacity,
                                                                                                    static_cast<int32_t>(capacity));
                                                         if (std::find(item.Mappings.begin(), item.Mappings.end(), index) == item.Mappings.end())
                                                             item.Mappings.push_back(index);
                                                         return true;
                                                     });
            item.Complete = item.Complete && enumerated;
            result.SeedBudgetExhausted = result.SeedBudgetExhausted || stepExhausted;
            result.ResourceLimitReached = result.ResourceLimitReached || candidateLimitReached;
            result.HeaderValidationIncomplete = result.HeaderValidationIncomplete || !item.Complete;
        }
        result.StorageMappings = mappings.size();
        for (StorageMapping &mapping : mappings)
        {
            ObjectStoreEvidence &owner = work[mapping.OwnerStore].Evidence;
            if (owner.FullScanCount == 0)
            {
                owner.FullScanBytesAtStart = fullScanBytes;
                owner.FullScanObjectChecksAtStart = fullScanObjectChecks;
            }
            mapping.Scan = ScanFullMapping(memory, mapping.Key, mapping.PlannedCapacity, maxSamples,
                                           fullScanBytes, fullScanObjectChecks);
            if (mapping.Scan.RequestedBytes != 0)
            {
                ++owner.FullScanCount;
                ++result.FullScanCount;
            }
            result.FullScanRequestedBytes += mapping.Scan.RequestedBytes;
            result.FullScanObjectChecks += mapping.Scan.ObjectChecks;
            if (mapping.Scan.BudgetLimited)
                ++result.FullScanBudgetHits;
            if (!mapping.Scan.Complete())
                result.HeaderValidationIncomplete = true;
        }
        for (StorageMapping &mapping : mappings)
        {
            if (!mapping.Scan.HasConsistentEvidence())
                continue;
            mapping.Scan.TailWitness = CheckTailWitness(memory, mapping.Key, mapping.Scan);
            if (mapping.Scan.TailWitness != ObjectHeaderOutcome::Validated)
            {
                mapping.Scan.ReadLimited = true;
                mapping.Scan.Passed = false;
                if (mapping.Scan.TailWitness == ObjectHeaderOutcome::ReadIncomplete)
                    result.HeaderValidationIncomplete = true;
            }
        }

        struct CalibrationWork
        {
            size_t StoreIndex = 0;
            size_t ContractIndex = 0;
            HeaderCandidate Header;
            const ScanStats *Full = nullptr;
            ObjectSeedEvidence Seed;
        };
        std::vector<CalibrationWork> calibrations;
        size_t remainingNamePoolWitnessCandidates = options.MaxNamePoolWitnessCandidates;
        for (size_t storeIndex = 0; storeIndex < work.size(); ++storeIndex)
        {
            StoreWork &item = work[storeIndex];
            const StoreObservation &store = item.Store;
            ObjectStoreEvidence &storeEvidence = item.Evidence;
            const auto finishStoreEvidence = [&](std::string storeResult)
            {
                storeEvidence.Result = std::move(storeResult);
                if (result.StoreEvidence.size() < options.MaxStoreEvidence)
                    result.StoreEvidence.push_back(std::move(storeEvidence));
                else
                    ++result.StoresUnlogged;
            };
            for (const size_t index : item.Mappings)
            {
                const StorageMapping &mapping = mappings[index];
                const FullScanOutcome &scan = mapping.Scan;
                const bool reused = mapping.OwnerStore != storeIndex;
                if (reused)
                    ++storeEvidence.FullScanReuses;
                if (storeEvidence.FullScans.size() >= kMaxFullScanEvidence)
                    continue;
                ObjectFullScanEvidence evidence;
                evidence.MappingId = index;
                evidence.ElementsPerChunk = mapping.Key.ElementsPerChunk;
                evidence.Reused = reused;
                evidence.RequestedBytes = scan.RequestedBytes;
                evidence.ObjectChecks = scan.ObjectChecks;
                evidence.Scanned = scan.Stats.Tested != 0;
                evidence.Capacity = static_cast<int64_t>(scan.Stats.Tested);
                evidence.PlannedCapacity = scan.PlannedCapacity;
                evidence.Complete = scan.Complete();
                evidence.ReadFailures = scan.Stats.ReadFailures;
                evidence.Tested = scan.Stats.Tested;
                evidence.Valid = scan.Stats.Valid;
                evidence.Empty = scan.Stats.Empty;
                evidence.Invalid = scan.Stats.Invalid;
                evidence.InvalidBetweenValid = scan.Stats.InvalidBetweenValid;
                evidence.DerivedCount = scan.Stats.DerivedCount;
                evidence.NonEmptyExtent = scan.Stats.NonEmptyExtent;
                evidence.GatesPassed = scan.Passed;
                if (!scan.Passed)
                    evidence.GateFailure = scan.TailWitness == ObjectHeaderOutcome::BoundaryChanged
                                               ? "tail-witness-contradicted"
                                           : scan.BudgetLimited ? "budget-starved"
                                           : scan.ReadLimited   ? "scan-or-witness-read-incomplete"
                                                                : GateFailureReason(scan.Stats);
                storeEvidence.FullScans.push_back(std::move(evidence));
            }
            struct EvaluatedHeader
            {
                HeaderCandidate Header;
                const ScanStats *Full = nullptr;
                int32_t CountAtGate = -1;
                bool Validated = false;
            };
            std::optional<EvaluatedHeader> selectedHeader;
            HeaderOutcomeCounts outcomes{};
            size_t survivors = 0;
            size_t validatedCount = 0;
            bool overflow = false;
            bool stepExhausted = false;
            bool candidateLimitReached = false;
            FullScanOutcome prefixScan;
            prefixScan.Stats = store.Prefix;
            prefixScan.Generation = addressSpaceGeneration;
            bool genericObserved = false;
            const auto evaluateHeader = [&](const HeaderCandidate &header)
            {
                const auto found = mappingIndices.find(MappingKey(store, header));
                const FullScanOutcome *scan = found == mappingIndices.end()
                                                  ? (header.SourceFamily ? nullptr : &prefixScan)
                                                  : &mappings[found->second].Scan;
                int32_t countAtGate = -1;
                ObjectHeaderOutcome outcome = CheckHeaderSnapshot(memory, store, header, countAtGate);
                bool usable = false;
                if (outcome == ObjectHeaderOutcome::Validated)
                {
                    if (!scan)
                        outcome = ObjectHeaderOutcome::NotEvaluated;
                    else if (memory.AddressSpaceGeneration() != scan->Generation ||
                             scan->TailWitness == ObjectHeaderOutcome::BoundaryChanged)
                        outcome = ObjectHeaderOutcome::BoundaryChanged;
                    else if (scan->Stats.DerivedCount > header.MaxElements)
                        outcome = ObjectHeaderOutcome::CapacityContradicted;
                    else if (scan->Stats.DerivedCount > countAtGate)
                        outcome = ObjectHeaderOutcome::DerivedExceedsCount;
                    else if (!header.SourceFamily)
                    {
                        outcome = ObjectHeaderOutcome::FieldIdentityUnproven;
                        usable = scan->HasConsistentEvidence();
                    }
                    else if (!scan->Complete())
                    {
                        outcome = scan->BudgetLimited ? ObjectHeaderOutcome::BudgetStarved : ObjectHeaderOutcome::ReadIncomplete;
                        usable = scan->HasConsistentEvidence();
                    }
                    else if (!scan->Passed)
                        outcome = ObjectHeaderOutcome::FullScanRejected;
                    else
                        usable = true;
                }
                ++outcomes[static_cast<size_t>(outcome)];
                if (storeEvidence.Headers.size() < options.MaxHeaderEvidencePerStore)
                {
                    ObjectHeaderEvidence evidence;
                    evidence.Base = header.Root;
                    evidence.ObjectsOffset = header.ObjectsOffset;
                    evidence.CountOffset = header.CountOffset;
                    evidence.Count = header.Count;
                    evidence.CountAtGate = countAtGate;
                    evidence.MaxChunksOffset = header.MaxChunksOffset;
                    evidence.MaxChunks = header.MaxChunks;
                    evidence.NumChunksOffset = header.NumChunksOffset;
                    evidence.NumChunks = header.NumChunks;
                    evidence.MaxElementsOffset = header.MaxElementsOffset;
                    evidence.MaxElements = header.MaxElements;
                    evidence.Capacity = scan ? static_cast<int64_t>(scan->Stats.Tested) : -1;
                    evidence.FullScanBytesLeft = fullScanBytes;
                    evidence.FullScanObjectChecksLeft = fullScanObjectChecks;
                    evidence.Outcome = outcome;
                    storeEvidence.Headers.push_back(std::move(evidence));
                }
                const bool rejected = outcome == ObjectHeaderOutcome::CapacityContradicted ||
                                      outcome == ObjectHeaderOutcome::DerivedExceedsCount ||
                                      outcome == ObjectHeaderOutcome::FullScanRejected ||
                                      outcome == ObjectHeaderOutcome::BoundaryChanged;
                if (rejected)
                    return true;
                const bool validated = outcome == ObjectHeaderOutcome::Validated;
                if (!validated)
                    result.HeaderValidationIncomplete = true;
                if (!usable)
                    return true;
                if (!header.SourceFamily)
                {
                    genericObserved = true;
                    return true;
                }
                if (validated)
                {
                    ++validatedCount;
                    if (validatedCount > 1)
                    {
                        result.ContractsAmbiguous = true;
                        return false;
                    }
                    ++result.HeaderValidations;
                }
                if (++survivors > options.MaxHeaderCandidates)
                {
                    overflow = true;
                    return false;
                }
                if (!selectedHeader || (validated && !selectedHeader->Validated))
                    selectedHeader = EvaluatedHeader{header, &scan->Stats, countAtGate, validated};
                return true;
            };
            bool evaluatedAllTyped = true;
            for (const HeaderCandidate &header : item.Headers)
            {
                if (!evaluateHeader(header))
                {
                    evaluatedAllTyped = false;
                    break;
                }
            }
            bool enumerated = item.Complete && evaluatedAllTyped;
            const bool tailContradicted = std::any_of(item.Mappings.begin(), item.Mappings.end(),
                                                      [&](size_t index)
                                                      { return mappings[index].Scan.TailWitness == ObjectHeaderOutcome::BoundaryChanged; });
            if (item.Complete && evaluatedAllTyped && validatedCount == 0 && survivors == 0 && !tailContradicted)
            {
                const StorageMappingKey prefixMapping{store.Layout, {store.Chunks.front()}, 0};
                prefixScan.TailWitness = CheckTailWitness(memory, prefixMapping, prefixScan);
                if (prefixScan.TailWitness == ObjectHeaderOutcome::BoundaryChanged)
                    ++outcomes[static_cast<size_t>(ObjectHeaderOutcome::BoundaryChanged)];
                else
                    enumerated = EnumerateHeaders(store, item.Windows, headerStepBudget, stepExhausted,
                                                  options.MaxHeaderCandidates, candidateLimitReached, false,
                                                  [&](const HeaderCandidate &header)
                                                  {
                                                      ++result.HeaderCandidates;
                                                      ++storeEvidence.HeaderCount;
                                                      storeEvidence.MaxHeaderCount = std::max(storeEvidence.MaxHeaderCount, header.Count);
                                                      return evaluateHeader(header);
                                                  });
            }
            result.SeedBudgetExhausted = result.SeedBudgetExhausted || stepExhausted;
            result.ResourceLimitReached = result.ResourceLimitReached || candidateLimitReached;
            if (candidateLimitReached)
                overflow = true;
            if (!enumerated || !item.Complete)
                result.HeaderValidationIncomplete = true;
            // 通用数值假设保留存储层面的事实信息，但不据此确定任何 count/capacity 字段的映射关系
            const auto retainStorageEvidence = [&]()
            {
                if (!genericObserved)
                    return;
                ObjectArrayContract observation;
                observation.Root = store.Root;
                observation.State = ContractState::Observed;
                observation.ObjectArray.Fixed = store.Fixed;
                observation.ObjectArray.ItemStride = store.Layout.Stride;
                observation.ObjectArray.ItemObjectOffset = 0;
                observation.ObjectArray.ItemIndexOffset = store.Layout.IndexOffset;
                observation.Evidence.push_back({EvidenceKind::TableLoad, store.Root, store.Root});
                result.Contracts.push_back(std::move(observation));
                UObjectLayoutContract uobject;
                uobject.ObjectRoot = store.Root;
                uobject.State = ContractState::Observed;
                uobject.UObject.InternalIndex = store.Layout.IndexOffset;
                result.UObjectLayouts.push_back(std::move(uobject));
            };
            if (overflow)
            {
                ++result.HeaderOverflowStores;
                retainStorageEvidence();
                finishStoreEvidence("candidate-overflow");
                continue;
            }
            if (validatedCount > 1)
            {
                result.ContractsAmbiguous = true;
                finishStoreEvidence("incompatible-multiple");
                continue;
            }
            const bool headerSelectionUnique = validatedCount != 0 ? validatedCount == 1 : survivors == 1;
            if (!enumerated || !item.Complete || !headerSelectionUnique || !selectedHeader ||
                (validatedCount != 0 && !selectedHeader->Validated))
            {
                retainStorageEvidence();
                if (survivors > 1 || validatedCount > 1)
                    finishStoreEvidence("unresolved-multiple");
                else if (!enumerated || !item.Complete)
                    finishStoreEvidence("header-search-incomplete");
                else if (storeEvidence.HeaderCount == 0)
                    finishStoreEvidence("no-header");
                else
                    finishStoreEvidence("no-validated-header " + SummarizeHeaderOutcomes(outcomes));
                continue;
            }
            const EvaluatedHeader &selected = *selectedHeader;
            if (!store.Fixed)
            {
                storeEvidence.ChunkCount = selected.Header.NumChunks;
                storeEvidence.ChunkPointers.resize(static_cast<size_t>(selected.Header.NumChunks));
            }
            const bool onlyObserved = !selected.Validated;
            ObjectSeedEvidence seed = MakeSeedEvidence(store, selected.Header, *selected.Full);
            ObjectArrayContract contract;
            contract.Root = selected.Header.Root;
            contract.State = onlyObserved ? ContractState::Observed : ContractState::Validated;
            contract.PublicationSafe = selected.Validated;
            ObjectArrayFields &fields = contract.ObjectArray;
            fields.ObjectsOffset = selected.Header.ObjectsOffset;
            fields.MaxElementsOffset = selected.Header.MaxElementsOffset;
            fields.NumElementsOffset = selected.Header.CountOffset;
            fields.MaxChunksOffset = selected.Header.MaxChunksOffset;
            fields.NumChunksOffset = selected.Header.NumChunksOffset;
            fields.ElementsPerChunk = store.Fixed ? 0 : selected.Header.ElementsPerChunk;
            fields.ItemStride = store.Layout.Stride;
            fields.ItemObjectOffset = 0;
            fields.ItemIndexOffset = store.Layout.IndexOffset;
            fields.Fixed = store.Fixed;
            contract.Observation.Count = static_cast<uint32_t>(selected.CountAtGate);
            contract.Observation.MaxElements = static_cast<uint32_t>(selected.Header.MaxElements);
            contract.Observation.Chunks = static_cast<uint32_t>(selected.Header.NumChunks);
            if (!fields.Complete())
            {
                finishStoreEvidence("fields-incomplete");
                continue;
            }
            contract.Evidence.push_back({EvidenceKind::TableLoad, contract.Root, store.Root});
            contract.Evidence.push_back({EvidenceKind::EntryLoad, contract.Root,
                                         static_cast<uint64_t>(selected.CountAtGate)});
            contract.Evidence.push_back({EvidenceKind::ScaleAdd, contract.Root,
                                         static_cast<uint64_t>(store.Layout.Stride)});
            calibrations.push_back({storeIndex, result.Contracts.size(), selected.Header, selected.Full, std::move(seed)});
            UObjectLayoutContract uobject;
            uobject.ObjectRoot = contract.Root;
            result.UObjectLayouts.push_back(std::move(uobject));
            result.Contracts.push_back(std::move(contract));
            finishStoreEvidence(onlyObserved ? "observed-header" : "contract");
        }

        result.ObjectArrayReadBudgetExhausted = memory.Exhausted();
        const bool provisionalPoolPresent = std::any_of(nameValidations.begin(), nameValidations.end(),
                                                        [](const NameValidation &validation)
                                                        { return validation.ProvisionalPool.has_value(); });
        if (provisionalPoolPresent && calibrations.empty())
        {
            result.NamePoolWitnessSearchComplete = false;
            ++result.CalibrationsSkippedForProvisionalPool;
        }
        for (CalibrationWork &calibration : calibrations)
        {
            ObjectSeedEvidence &seed = calibration.Seed;
            UObjectLayoutContract uobject =
                CalibrateUObject(memory, names, work[calibration.StoreIndex].Store, calibration.Header,
                                 *calibration.Full,
                                 result.Contracts[calibration.ContractIndex].PublicationSafe &&
                                     result.Contracts[calibration.ContractIndex].ObjectArray.Complete(),
                                 seed, options, structuralFieldBudget, nameValidations,
                                 remainingNamePoolWitnessCandidates,
                                 result.NamePoolWitnesses, result.NamePoolWitnessSearchComplete,
                                 result.NamePoolWitnessAmbiguous, result.NamePoolWitnessStats);
            result.StructuralFieldReads += seed.FieldReads;
            result.StructuralBudgetExhausted = result.StructuralBudgetExhausted || seed.FieldBudgetExhausted;
            result.StructuralValidationIncomplete = result.StructuralValidationIncomplete || !seed.FieldSearchComplete;
            if (result.Contracts[calibration.ContractIndex].State != ContractState::Validated &&
                uobject.State == ContractState::Validated)
                uobject.State = ContractState::Observed;
            uobject.PublicationSafe = result.Contracts[calibration.ContractIndex].PublicationSafe &&
                                      uobject.State == ContractState::Validated;
            result.UObjectLayouts[calibration.ContractIndex] = std::move(uobject);
            if (result.Seeds.size() < options.MaxSeeds)
                result.Seeds.push_back(std::move(seed));
            else
                ++result.SeedsOmitted;
        }

        if (result.RootsSkipped > 0)
            result.SeedBudgetExhausted = true;
        const ObjectArrayContract *validated = nullptr;
        for (const ObjectArrayContract &contract : result.Contracts)
        {
            if (contract.State != ContractState::Validated)
                continue;
            if (validated && (validated->Root != contract.Root || !(validated->ObjectArray == contract.ObjectArray)))
                result.ContractsAmbiguous = true;
            if (!validated)
                validated = &contract;
        }
        const UObjectLayoutContract *validatedUObject = nullptr;
        for (const UObjectLayoutContract &contract : result.UObjectLayouts)
        {
            result.UObjectLayoutsAmbiguous = result.UObjectLayoutsAmbiguous || contract.State == ContractState::Ambiguous;
            if (contract.State != ContractState::Validated)
                continue;
            if (validatedUObject &&
                (validatedUObject->ObjectRoot != contract.ObjectRoot || !(validatedUObject->UObject == contract.UObject) ||
                 !(validatedUObject->FName.FName == contract.FName.FName)))
                result.UObjectLayoutsAmbiguous = true;
            if (!validatedUObject)
                validatedUObject = &contract;
        }
        if (result.Contracts.size() > options.MaxCandidates)
            result.ContractsOmitted = result.Contracts.size() - options.MaxCandidates;
        result.ReadOperations = memory.Operations();
        result.ReadBudgetExhausted = memory.Exhausted();
        result.AddressSpaceChanged = memory.AddressSpaceGeneration() != addressSpaceGeneration;
        result.NamePoolWitnessSearchComplete = result.NamePoolWitnessSearchComplete && !memory.Exhausted() &&
                                               !result.AddressSpaceChanged;
        std::vector<NamePoolWitness> uniqueNamePoolWitnesses;
        for (NamePoolWitness &witness : result.NamePoolWitnesses)
        {
            const auto existing = std::find_if(uniqueNamePoolWitnesses.begin(), uniqueNamePoolWitnesses.end(),
                                               [&](const NamePoolWitness &other)
                                               {
                                                   return other.ContractIndex == witness.ContractIndex &&
                                                          other.Root == witness.Root &&
                                                          other.Fields == witness.Fields &&
                                                          other.Decoder.Family == witness.Decoder.Family &&
                                                          other.Decoder.Key == witness.Decoder.Key &&
                                                          other.UObjectNameOffset == witness.UObjectNameOffset;
                                               });
            if (existing == uniqueNamePoolWitnesses.end())
                uniqueNamePoolWitnesses.push_back(std::move(witness));
        }
        result.NamePoolWitnesses = std::move(uniqueNamePoolWitnesses);
        for (size_t index = 0; index < result.NamePoolWitnesses.size(); ++index)
        {
            for (size_t other = index + 1; other < result.NamePoolWitnesses.size(); ++other)
            {
                if (result.NamePoolWitnesses[index].Root == result.NamePoolWitnesses[other].Root)
                    result.NamePoolWitnessAmbiguous = true;
            }
        }
        const bool objectArrayComplete = result.IsObjectArrayComplete();
        const bool uobjectComplete = result.IsComplete();
        if (!objectArrayComplete)
        {
            for (ObjectArrayContract &contract : result.Contracts)
            {
                if (contract.State == ContractState::Validated)
                    contract.State = ContractState::Observed;
            }
        }
        if (!uobjectComplete)
        {
            for (UObjectLayoutContract &contract : result.UObjectLayouts)
            {
                if (contract.State == ContractState::Validated)
                    contract.State = ContractState::Observed;
            }
        }
        if (result.ContractsOmitted != 0)
        {
            result.Contracts.resize(options.MaxCandidates);
            result.UObjectLayouts.resize(options.MaxCandidates);
        }
        return result;
    }

} // namespace nextdumper::analysis
