#include "nextdumper/analysis/ObjectContractScanner.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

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
        constexpr int32_t kMaxChunks = 8;
        constexpr int32_t kMaxElements = 0x08000000;
        constexpr int32_t kHeaderWindow = 0x60;
        constexpr size_t kReadChunkBytes = 64 * 1024;
        constexpr size_t kMaxFullScanEvidence = 4;

        std::optional<uintptr_t> AddOffset(uintptr_t base, int64_t offset)
        {
            if (offset >= 0)
            {
                const uintptr_t value = static_cast<uintptr_t>(offset);
                if (base > UINTPTR_MAX - value)
                    return std::nullopt;
                return base + value;
            }
            const uintptr_t value = static_cast<uintptr_t>(-(offset + 1)) + 1;
            if (base < value)
                return std::nullopt;
            return base - value;
        }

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
            if (object == 0 || !memory.IsReadable(object, sizeof(uintptr_t)))
                return false;
            uintptr_t vtable = 0;
            uintptr_t function = 0;
            if (!ReadPointer(memory, object, vtable))
            {
                if (readFailed)
                    *readFailed = true;
                return false;
            }
            if (vtable == 0 || !memory.IsReadable(vtable, sizeof(uintptr_t)))
                return false;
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
                if (view_.Root == 0)
                    return false;
                if (view_.Family == NameStoreFamily::Array)
                    return view_.Array.Complete();
                return view_.Family == NameStoreFamily::Pool && view_.Pool.Complete() &&
                       view_.Pool.BlocksBit < 32 && view_.Pool.LengthShift < 16;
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
                if (blockIndex < 0 || blockIndex >= 8192)
                    return false;
                const uint32_t within = stable & ((1u << fields.BlocksBit) - 1u);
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
                if (length <= 0 || length > 1024 || wide)
                    return false;
                std::vector<uint8_t> text(static_cast<size_t>(length));
                const auto textAddress = entry ? AddOffset(*entry, fields.StringOffset) : std::nullopt;
                if (!textAddress || !ReadExact(memory_, *textAddress, text.data(), text.size()) ||
                    !decoder_.Apply(text.data(), text.size(), text.size(), false) ||
                    !std::all_of(text.begin(), text.end(), [](uint8_t value)
                                 { return value >= 0x20 && value <= 0x7E; }))
                    return false;
                out.assign(reinterpret_cast<const char *>(text.data()), text.size());
                return true;
            }

            bool ResolveArray(uint32_t index, std::string &out) const
            {
                const NameArrayFields &fields = view_.Array;
                const uint32_t chunkIndex = index >> fields.ChunkShift;
                if (chunkIndex >= 8192)
                    return false;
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
                    (entryIndex & 1u) != 0)
                    return false;
                const auto textAddress = AddOffset(entry, fields.StringOffset);
                if (!textAddress)
                    return false;
                const auto printable = [](uint8_t value)
                { return value >= 0x20 && value <= 0x7E; };
                // 按窗口读取并在本地找结尾零：逐字节读会把一次名称解析放大成上千次远程读取
                constexpr size_t kTextWindow = 64;
                std::array<uint8_t, 1024> text{};
                size_t length = 0;
                bool terminated = false;
                while (!terminated && length < text.size())
                {
                    const size_t want = std::min(kTextWindow, text.size() - length);
                    if (!ReadExact(memory_, *textAddress + length, text.data() + length, want))
                        return false;
                    for (size_t position = length; position < length + want; ++position)
                    {
                        if (text[position] == 0)
                        {
                            length = position;
                            terminated = true;
                            break;
                        }
                        if (!printable(text[position]))
                            return false;
                    }
                    if (!terminated)
                        length += want;
                }
                if (!terminated || length == 0)
                    return false;
                if (!decoder_.Apply(text.data(), length, length, false))
                    return false;
                out.assign(reinterpret_cast<const char *>(text.data()), length);
                return true;
            }

            const MemoryView &memory_;
            NameStoreView view_;
            NameTextCodec decoder_;
            std::unordered_map<int32_t, std::string> cache_;
        };

        bool ReadNameAt(const MemoryView &memory, NameResolver &names, uintptr_t object,
                        int32_t offset, std::string &out)
        {
            const auto address = AddOffset(object, offset);
            int32_t raw = 0;
            return address && ReadInt32(memory, *address, raw) && names.Resolve(raw, out) && !out.empty();
        }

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
            uint64_t InvalidSinceValid = 0;
            int32_t DerivedCount = 0;
            int32_t NonEmptyExtent = 0;
            std::array<int32_t, kMaxChunks> ChunkValid{};
            std::array<int32_t, kMaxChunks> ChunkEmpty{};
            std::array<int32_t, kMaxChunks> ChunkInvalid{};
            std::array<int32_t, kMaxChunks> ChunkLastValid{};
            std::vector<ObjectSample> Samples;

            ScanStats()
            {
                ChunkLastValid.fill(-1);
            }
        };

        void ScanItems(const MemoryView &memory, uintptr_t storage, const ItemLayout &layout,
                       int32_t baseIndex, int32_t count, size_t chunkIndex, size_t maxSamples,
                       ScanStats &stats)
        {
            const auto recordInvalid = [&]()
            {
                ++stats.Invalid;
                ++stats.InvalidSinceValid;
                if (chunkIndex < stats.ChunkInvalid.size())
                    ++stats.ChunkInvalid[chunkIndex];
            };
            for (int32_t within = 0; within < count; ++within)
            {
                const int32_t index = baseIndex + within;
                const auto item = AddOffset(storage, static_cast<int64_t>(within) * layout.Stride);
                ++stats.Tested;
                uintptr_t object = 0;
                if (!item || !ReadPointer(memory, *item, object))
                {
                    ++stats.ReadFailures;
                    recordInvalid();
                    continue;
                }
                if (object == 0)
                {
                    ++stats.Empty;
                    if (chunkIndex < stats.ChunkEmpty.size())
                        ++stats.ChunkEmpty[chunkIndex];
                    continue;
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
                    recordInvalid();
                    continue;
                }
                ++stats.Valid;
                stats.InvalidBetweenValid += std::exchange(stats.InvalidSinceValid, 0);
                if (chunkIndex < stats.ChunkValid.size())
                {
                    ++stats.ChunkValid[chunkIndex];
                    stats.ChunkLastValid[chunkIndex] = index;
                }
                stats.DerivedCount = std::max(stats.DerivedCount, index + 1);
                if (stats.Samples.size() < maxSamples)
                    stats.Samples.push_back({index, object});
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

        // 块长度由块内首个自洽项的 InternalIndex 与其槽位差推得，不依赖全局块长常量
        std::optional<int32_t> MeasureChunkBase(const MemoryView &memory, uintptr_t chunk,
                                                const ItemLayout &layout, size_t sampleCount)
        {
            for (size_t within = 0; within < sampleCount; ++within)
            {
                const auto item = AddOffset(chunk, static_cast<int64_t>(within) * layout.Stride);
                uintptr_t object = 0;
                if (!item || !ReadPointer(memory, *item, object) || object == 0 ||
                    !IsLikelyObject(memory, object))
                    continue;
                const auto indexAddress = AddOffset(object, layout.IndexOffset);
                int32_t reported = -1;
                if (!indexAddress || !ReadInt32(memory, *indexAddress, reported))
                    continue;
                const int64_t base = static_cast<int64_t>(reported) - static_cast<int64_t>(within);
                if (base < 0 || base > INT32_MAX)
                    return std::nullopt;
                return static_cast<int32_t>(base);
            }
            return std::nullopt;
        }

        std::vector<ItemLayout> RecoverLayouts(const MemoryView &memory, uintptr_t storage,
                                               size_t sampleCount)
        {
            std::vector<ItemLayout> layouts;
            for (const int32_t stride : {8, 16, 24, 32})
            {
                std::vector<ObjectSample> live;
                for (size_t index = 0; index < sampleCount; ++index)
                {
                    const auto item = AddOffset(storage, static_cast<int64_t>(index) * stride);
                    uintptr_t object = 0;
                    if (item && ReadPointer(memory, *item, object) && object != 0 &&
                        IsLikelyObject(memory, object))
                        live.push_back({static_cast<int32_t>(index), object});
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
            // 由块内实测推得的块长，0 表示尚未测出（仅单块或 fixed 容器）
            int32_t ElementsPerChunk = 0;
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
                                                        size_t sampleCount,
                                                        StoreProbeRejection &rejection)
        {
            StoreObservation store;
            store.Root = root;
            store.References = references;
            // 块 0 的首项索引为 0，因此块 N 的基准索引必须是 N 与块长的整数倍
            int32_t elementsPerChunk = 0;
            for (int32_t chunkIndex = 0; chunkIndex < kMaxChunks; ++chunkIndex)
            {
                const auto slot = AddOffset(root, static_cast<int64_t>(chunkIndex) * sizeof(uintptr_t));
                uintptr_t chunk = 0;
                if (!slot || !ReadPointer(memory, *slot, chunk) || chunk == 0 ||
                    (chunk & (sizeof(uintptr_t) - 1)) != 0 ||
                    !memory.IsReadable(chunk, sizeof(uintptr_t)) || memory.IsExecutable(chunk, sizeof(uintptr_t)))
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
                else
                {
                    // 块长由块内实测的基准索引反推，不依赖任何固定块长常量
                    // 后续块必须以该基准按绝对 InternalIndex 通过同一前缀门禁
                    const auto base = MeasureChunkBase(memory, chunk, store.Layout, sampleCount);
                    if (!base || static_cast<int64_t>(*base) % chunkIndex != 0)
                        break;
                    const int32_t measured = *base / chunkIndex;
                    if (elementsPerChunk == 0)
                        elementsPerChunk = measured;
                    else if (elementsPerChunk != measured)
                        break;
                    if (!ValidateLayout(memory, chunk, store.Layout, *base, sampleCount))
                    {
                        ScanStats sparse;
                        ScanItems(memory, chunk, store.Layout, *base, static_cast<int32_t>(sampleCount),
                                  0, sampleCount, sparse);
                        if (sparse.Valid == 0 || sparse.Invalid != 0)
                            break;
                    }
                }
                store.Chunks.push_back(chunk);
            }
            if (store.Chunks.empty())
                return std::nullopt;
            store.ElementsPerChunk = !store.Fixed && elementsPerChunk > 0 ? elementsPerChunk : 0;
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
            // 匹配标准 FFixedUObjectArray 的相对字段模型；槽位扫描只能提供计数下界
            [[nodiscard]] bool HasFixedFieldOrder() const
            {
                return MaxElementsAddress >= ObjectsAddress && CountAddress >= MaxElementsAddress &&
                       MaxElementsAddress - ObjectsAddress == sizeof(uintptr_t) &&
                       CountAddress - MaxElementsAddress == sizeof(int32_t);
            }
        };

        bool SameHeader(const HeaderCandidate &left, const HeaderCandidate &right)
        {
            return left.ObjectsAddress == right.ObjectsAddress && left.CountAddress == right.CountAddress &&
                   left.MaxChunksAddress == right.MaxChunksAddress &&
                   left.NumChunksAddress == right.NumChunksAddress &&
                   left.MaxElementsAddress == right.MaxElementsAddress;
        }

        bool BetterRepresentation(const HeaderCandidate &candidate, const HeaderCandidate &current)
        {
            if (candidate.ObjectsOffset != current.ObjectsOffset)
                return candidate.ObjectsOffset < current.ObjectsOffset;
            return candidate.Root < current.Root;
        }

        bool AddHeader(std::vector<HeaderCandidate> &headers, const HeaderCandidate &candidate,
                       size_t maxCandidates)
        {
            for (HeaderCandidate &existing : headers)
            {
                if (!SameHeader(existing, candidate))
                    continue;
                if (BetterRepresentation(candidate, existing))
                    existing = candidate;
                return true;
            }
            if (headers.size() >= maxCandidates)
                return false;
            headers.push_back(candidate);
            return true;
        }

        int32_t DeriveElementsPerChunk(int32_t maxElements, int32_t maxChunks)
        {
            if (maxChunks <= 0 || maxElements % maxChunks != 0)
                return -1;
            const int32_t elementsPerChunk = maxElements / maxChunks;
            return elementsPerChunk >= 0x1000 && elementsPerChunk <= 0x200000 ? elementsPerChunk : -1;
        }

        std::vector<HeaderCandidate> RecoverHeaders(const MemoryView &memory,
                                                    const StoreObservation &store,
                                                    uint64_t &remainingSteps,
                                                    size_t maxCandidates,
                                                    bool &stepBudgetExhausted,
                                                    bool &candidateOverflow,
                                                    bool &readFailed)
        {
            std::vector<HeaderCandidate> headers;
            for (const uintptr_t reference : store.References)
            {
                for (int32_t objectsOffset = 0; objectsOffset <= 64; objectsOffset += 4)
                {
                    if (reference < static_cast<uintptr_t>(objectsOffset))
                        continue;
                    const uintptr_t base = reference - static_cast<uintptr_t>(objectsOffset);
                    if ((base & 3u) != 0 || base > UINTPTR_MAX - kHeaderWindow ||
                        !memory.IsReadable(base, kHeaderWindow))
                        continue;
                    std::array<int32_t, kHeaderWindow / 4> values{};
                    if (!ReadExact(memory, base, values.data(), sizeof(values)))
                    {
                        readFailed = true;
                        continue;
                    }
                    const int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
                    if (store.Fixed)
                    {
                        for (int32_t maxElementsOffset = 0; maxElementsOffset < kHeaderWindow;
                             maxElementsOffset += 4)
                        {
                            if (remainingSteps == 0)
                            {
                                stepBudgetExhausted = true;
                                return headers;
                            }
                            --remainingSteps;
                            const int32_t maxElements = values[maxElementsOffset / 4];
                            if (maxElements <= 0 || maxElements > kMaxElements ||
                                Overlaps(maxElementsOffset, 4, objectsOffset, pointerSize))
                                continue;
                            for (int32_t countOffset = 0; countOffset < kHeaderWindow; countOffset += 4)
                            {
                                if (remainingSteps == 0)
                                {
                                    stepBudgetExhausted = true;
                                    return headers;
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
                                if (!AddHeader(headers, candidate, maxCandidates))
                                {
                                    candidateOverflow = true;
                                    return headers;
                                }
                            }
                        }
                        continue;
                    }
                    for (int32_t numChunksOffset = 0; numChunksOffset < kHeaderWindow; numChunksOffset += 4)
                    {
                        if (remainingSteps == 0)
                        {
                            stepBudgetExhausted = true;
                            return headers;
                        }
                        --remainingSteps;
                        const int32_t numChunks = values[numChunksOffset / 4];
                        if (numChunks != static_cast<int32_t>(store.Chunks.size()))
                            continue;
                        for (int32_t maxChunksOffset = 0; maxChunksOffset < kHeaderWindow; maxChunksOffset += 4)
                        {
                            if (remainingSteps == 0)
                            {
                                stepBudgetExhausted = true;
                                return headers;
                            }
                            --remainingSteps;
                            const int32_t maxChunks = values[maxChunksOffset / 4];
                            if (maxChunks < numChunks || maxChunks > 64)
                                continue;
                            for (int32_t maxElementsOffset = 0; maxElementsOffset < kHeaderWindow;
                                 maxElementsOffset += 4)
                            {
                                if (remainingSteps == 0)
                                {
                                    stepBudgetExhausted = true;
                                    return headers;
                                }
                                --remainingSteps;
                                const int32_t maxElements = values[maxElementsOffset / 4];
                                if (maxElements <= 0 || maxElements > kMaxElements)
                                    continue;
                                const int32_t elementsPerChunk = DeriveElementsPerChunk(maxElements, maxChunks);
                                if (elementsPerChunk < 0)
                                    continue;
                                // 块内实测的基准索引已排除块长之外的可能，两者必须一致
                                if (store.ElementsPerChunk > 0 && store.ElementsPerChunk != elementsPerChunk)
                                    continue;
                                for (int32_t countOffset = 0; countOffset < kHeaderWindow; countOffset += 4)
                                {
                                    if (remainingSteps == 0)
                                    {
                                        stepBudgetExhausted = true;
                                        return headers;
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
                                    if (!AddHeader(headers, candidate, maxCandidates))
                                    {
                                        candidateOverflow = true;
                                        return headers;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return headers;
        }

        struct FullScanOutcome
        {
            ScanStats Stats;
            int32_t PlannedCapacity = 0;
            bool BudgetLimited = false;
            bool ReadLimited = false;
            bool Passed = false;

            [[nodiscard]] bool Complete() const
            {
                return !BudgetLimited && !ReadLimited && Stats.ReadFailures == 0 &&
                       Stats.Tested == static_cast<uint64_t>(PlannedCapacity);
            }
        };

        // 可读范围只约束探测，不证明远端数组的分配容量
        int32_t ReadableItemPrefix(const MemoryView &memory, uintptr_t storage, int32_t stride, int32_t wanted)
        {
            if (stride <= 0 || wanted <= 0)
                return 0;
            const auto readable = [&](int32_t count)
            {
                const uint64_t bytes = static_cast<uint64_t>(count) * static_cast<uint32_t>(stride);
                return bytes <= UINTPTR_MAX - storage && memory.IsReadable(storage, static_cast<size_t>(bytes));
            };
            if (readable(wanted))
                return wanted;
            int32_t low = 0;
            int32_t high = wanted;
            while (low < high)
            {
                const int32_t mid = low + (high - low + 1) / 2;
                if (readable(mid))
                    low = mid;
                else
                    high = mid - 1;
            }
            return low;
        }

        // 与 ScanFullStore 门禁同源的单因枚举，多因并存时并列输出，仅用于诊断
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
            if (stats.DerivedCount <= 0)
                append("no-derived");
            return reason;
        }

        FullScanOutcome ScanFullStore(const MemoryView &memory, const StoreObservation &store,
                                      int32_t capacity, int32_t elementsPerChunk, size_t maxSamples,
                                      uint64_t &remainingBudget)
        {
            FullScanOutcome outcome;
            outcome.PlannedCapacity = capacity;
            outcome.BudgetLimited = static_cast<uint64_t>(capacity) > remainingBudget;
            int32_t remaining = static_cast<int32_t>(std::min<uint64_t>(capacity, remainingBudget));
            for (size_t chunkIndex = 0; chunkIndex < store.Chunks.size() && remaining > 0; ++chunkIndex)
            {
                const int32_t wanted = store.Fixed ? remaining : std::min(elementsPerChunk, remaining);
                const int32_t readable = ReadableItemPrefix(memory, store.Chunks[chunkIndex], store.Layout.Stride, wanted);
                const int32_t baseIndex = store.Fixed ? 0 : static_cast<int32_t>(chunkIndex) * elementsPerChunk;
                ScanItems(memory, store.Chunks[chunkIndex], store.Layout, baseIndex, readable,
                          chunkIndex, maxSamples, outcome.Stats);
                remainingBudget -= static_cast<uint64_t>(readable);
                remaining -= readable;
                if (readable != wanted)
                {
                    outcome.ReadLimited = true;
                    break;
                }
            }
            outcome.Passed = !outcome.ReadLimited && outcome.Stats.ReadFailures == 0 &&
                             outcome.Stats.Valid >= 8 && outcome.Stats.InvalidBetweenValid <= outcome.Stats.Valid &&
                             outcome.Stats.DerivedCount > 0;
            return outcome;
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
                for (size_t index = 0; index < store.Chunks.size(); ++index)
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

        UObjectLayoutContract CalibrateUObject(const MemoryView &memory, NameResolver &names,
                                               const StoreObservation &store, const HeaderCandidate &header,
                                               const ScanStats &full, ObjectSeedEvidence &seed)
        {
            UObjectLayoutContract contract;
            contract.ObjectRoot = header.Root;
            contract.State = ContractState::Observed;
            contract.UObject.InternalIndex = store.Layout.IndexOffset;
            seed.IndexOffset = store.Layout.IndexOffset;
            seed.IndexHits = static_cast<uint32_t>(full.Samples.size());
            seed.Calibrated = true;
            seed.CalibrationDetail = "samples=" + std::to_string(full.Samples.size());
            if (full.Samples.empty())
                return contract;

            std::vector<OffsetStat> nameStats;
            if (names.Available())
            {
                for (int32_t offset = 0; offset <= 0x70; offset += 4)
                {
                    if (Overlaps(offset, 4, store.Layout.IndexOffset, 4))
                        continue;
                    OffsetStat stat;
                    stat.Offset = offset;
                    std::vector<std::string> unique;
                    for (const ObjectSample &sample : full.Samples)
                    {
                        std::string name;
                        if (!ReadNameAt(memory, names, sample.Address, offset, name))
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

            std::vector<OffsetStat> classStats;
            if (contract.UObject.Name >= 0)
            {
                for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x70;
                     offset += static_cast<int32_t>(sizeof(uintptr_t)))
                {
                    if (Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)),
                                 store.Layout.IndexOffset, 4) ||
                        Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), contract.UObject.Name, 8))
                        continue;
                    OffsetStat stat;
                    stat.Offset = offset;
                    for (const ObjectSample &sample : full.Samples)
                    {
                        const auto address = AddOffset(sample.Address, offset);
                        uintptr_t classObject = 0;
                        std::string className;
                        if (address && ReadPointer(memory, *address, classObject) &&
                            IsLikelyObject(memory, classObject) &&
                            ReadNameAt(memory, names, classObject, contract.UObject.Name, className))
                            ++stat.Hits;
                    }
                    stat.Primary = stat.Hits;
                    if (stat.Hits > 0)
                        classStats.push_back(stat);
                }
                const OffsetSelection selected = SelectOffset(std::move(classStats), 3);
                if (selected.Found)
                {
                    seed.ClassOffset = selected.Value.Offset;
                    seed.ClassHits = selected.Value.Hits;
                    if (!selected.Ambiguous)
                        contract.UObject.Class = selected.Value.Offset;
                    else
                        contract.State = ContractState::Ambiguous;
                }
                if (contract.UObject.Class >= 0)
                {
                    std::vector<std::string> uniqueClasses;
                    for (const ObjectSample &sample : full.Samples)
                    {
                        const auto address = AddOffset(sample.Address, contract.UObject.Class);
                        uintptr_t classObject = 0;
                        std::string className;
                        if (address && ReadPointer(memory, *address, classObject) &&
                            IsLikelyObject(memory, classObject) &&
                            ReadNameAt(memory, names, classObject, contract.UObject.Name, className) &&
                            std::find(uniqueClasses.begin(), uniqueClasses.end(), className) == uniqueClasses.end())
                            uniqueClasses.push_back(std::move(className));
                    }
                    seed.ClassUnique = static_cast<uint32_t>(uniqueClasses.size());
                }
            }

            std::vector<OffsetStat> outerStats;
            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x80;
                 offset += static_cast<int32_t>(sizeof(uintptr_t)))
            {
                if (Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)),
                             store.Layout.IndexOffset, 4) ||
                    (contract.UObject.Class >= 0 &&
                     Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)),
                              contract.UObject.Class, static_cast<int32_t>(sizeof(uintptr_t)))) ||
                    (contract.UObject.Name >= 0 &&
                     Overlaps(offset, static_cast<int32_t>(sizeof(uintptr_t)), contract.UObject.Name, 8)))
                    continue;
                OffsetStat stat;
                stat.Offset = offset;
                std::vector<uintptr_t> uniqueOuters;
                uint32_t namedOuters = 0;
                for (const ObjectSample &sample : full.Samples)
                {
                    const auto address = AddOffset(sample.Address, offset);
                    uintptr_t outer = 0;
                    if (!address || !ReadPointer(memory, *address, outer))
                        continue;
                    if (outer == 0 || IsLikelyObject(memory, outer))
                    {
                        ++stat.Hits;
                        if (outer != 0)
                        {
                            ++stat.Primary;
                            if (std::find(uniqueOuters.begin(), uniqueOuters.end(), outer) == uniqueOuters.end())
                                uniqueOuters.push_back(outer);
                            std::string outerName;
                            if (contract.UObject.Name >= 0 &&
                                ReadNameAt(memory, names, outer, contract.UObject.Name, outerName))
                                ++namedOuters;
                        }
                    }
                }
                stat.Secondary = stat.Hits;
                stat.Tertiary = static_cast<uint32_t>(uniqueOuters.size());
                stat.Quaternary = namedOuters;
                if (stat.Hits > 0)
                    outerStats.push_back(stat);
            }
            const OffsetSelection outer = SelectOffset(std::move(outerStats), 3);
            if (outer.Found)
            {
                seed.OuterOffset = outer.Value.Offset;
                seed.OuterHits = outer.Value.Hits;
                seed.OuterUnique = outer.Value.Tertiary;
                seed.OuterNamed = outer.Value.Quaternary;
                if (!outer.Ambiguous)
                    contract.UObject.Outer = outer.Value.Offset;
                else
                    contract.State = ContractState::Ambiguous;
            }

            if (contract.State == ContractState::Observed && contract.UObject.Complete())
            {
                const bool nameUsable = seed.NameHits >= 8 && seed.NameUnique >= 4;
                const bool classUsable = seed.ClassHits >= 8 && seed.ClassUnique >= 2;
                const bool outerUsable = seed.OuterHits >= 8 && seed.OuterUnique >= 3 && seed.OuterNamed >= 3;
                if (nameUsable && classUsable && outerUsable)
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
            seed.ChunkCount = static_cast<int32_t>(store.Chunks.size());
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

        struct HeaderOutcomeRecord
        {
            ObjectHeaderOutcome Outcome = ObjectHeaderOutcome::DerivedExceedsCount;
            uint64_t BudgetLeft = 0;
            int64_t Capacity = 0;
            // 门禁时刻重读的计数，-1 表示未取得该值
            int32_t CountAtGate = -1;
        };

        std::string SummarizeHeaderOutcomes(const std::vector<HeaderOutcomeRecord> &outcomes)
        {
            std::string summary;
            const auto append = [&](ObjectHeaderOutcome outcome)
            {
                const size_t count = std::count_if(outcomes.begin(), outcomes.end(),
                                                   [outcome](const HeaderOutcomeRecord &record)
                                                   { return record.Outcome == outcome; });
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
        ObjectContractScanResult result;
        if (!image.IsValid())
        {
            result.Error = "image-invalid";
            return result;
        }
        const MemoryView &memory = image.Memory();
        NameResolver names(memory, nameStore, nameDecoder);
        std::vector<DiscoveredRoot> roots;
        std::unordered_map<uintptr_t, size_t> rootIndices;
        std::unordered_set<uintptr_t> rejectedRoots;
        std::vector<uint8_t> buffer(kReadChunkBytes);
        bool processingBudgetExhausted = false;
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
            for (uint64_t offset = 0; offset < segmentBytes && result.ScannedBytes < options.MaxScanBytes;)
            {
                const size_t wanted = static_cast<size_t>(std::min<uint64_t>(
                    {kReadChunkBytes, segmentBytes - offset, options.MaxScanBytes - result.ScannedBytes}));
                if (wanted < sizeof(uintptr_t))
                    break;
                const auto address = AddOffset(segment.start, static_cast<int64_t>(offset));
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
                        roots[existing->second].References.push_back(*slot);
                        continue;
                    }
                    if (rejectedRoots.contains(target))
                        continue;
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
                }
                offset += wanted;
            }
        }
        result.BudgetExhausted = result.PlannedBytes > options.MaxScanBytes &&
                                 result.ScannedBytes >= options.MaxScanBytes;
        std::sort(roots.begin(), roots.end(), [](const DiscoveredRoot &left, const DiscoveredRoot &right)
                  { return left.Target < right.Target; });

        uint64_t headerStepBudget = options.MaxHeaderSteps;
        uint64_t fullScanBudget = options.MaxFullScanItems;
        uint64_t storeOrder = 0;
        for (DiscoveredRoot &root : roots)
        {
            if (processingBudgetExhausted)
                break;
            ++result.SeedRootsProbed;
            std::sort(root.References.begin(), root.References.end());
            root.References.erase(std::unique(root.References.begin(), root.References.end()), root.References.end());
            std::vector<StoreObservation> stores;
            if (root.ChunkLike)
            {
                StoreProbeRejection rejection = StoreProbeRejection::None;
                if (auto chunked = ProbeChunkStore(memory, root.Target, root.References, options.MaxSamples, rejection))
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
                if (auto fixed = ProbeFixedStore(memory, root.Target, root.References, options.MaxSamples, rejection))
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

            for (const StoreObservation &store : stores)
            {
                ++result.SeedCandidates;
                ObjectStoreEvidence storeEvidence;
                storeEvidence.Root = store.Root;
                storeEvidence.Fixed = store.Fixed;
                storeEvidence.Order = storeOrder++;
                storeEvidence.ItemStride = store.Layout.Stride;
                storeEvidence.ItemIndexOffset = store.Layout.IndexOffset;
                storeEvidence.PrefixValid = static_cast<uint32_t>(store.Prefix.Valid);
                storeEvidence.PrefixTested = static_cast<uint32_t>(store.Prefix.Tested);
                storeEvidence.ChunkCount = static_cast<int32_t>(store.Chunks.size());
                storeEvidence.ChunkPointers = store.Chunks;
                storeEvidence.ReferenceCount = store.References.size();
                storeEvidence.ReferenceSamples.assign(
                    store.References.begin(),
                    store.References.begin() + static_cast<ptrdiff_t>(std::min<size_t>(4, store.References.size())));
                storeEvidence.FullScanBudgetAtStart = fullScanBudget;
                const auto finishStoreEvidence = [&](std::string storeResult)
                {
                    storeEvidence.Result = std::move(storeResult);
                    if (result.StoreEvidence.size() < options.MaxStoreEvidence)
                        result.StoreEvidence.push_back(std::move(storeEvidence));
                    else
                        ++result.StoresUnlogged;
                };

                bool headerStepExhausted = false;
                bool headerOverflow = false;
                bool headerReadFailed = false;
                const auto headers = RecoverHeaders(memory, store, headerStepBudget,
                                                    options.MaxHeaderCandidates,
                                                    headerStepExhausted, headerOverflow, headerReadFailed);
                result.HeaderValidationIncomplete = result.HeaderValidationIncomplete || headerReadFailed;
                result.HeaderCandidates += headers.size();
                storeEvidence.HeaderCount = headers.size();
                for (const HeaderCandidate &header : headers)
                    storeEvidence.MaxHeaderCount = std::max(storeEvidence.MaxHeaderCount, header.Count);
                const auto captureHeaderEvidence = [&](const std::vector<HeaderOutcomeRecord> &outcomes)
                {
                    if (result.StoreEvidence.size() >= options.MaxStoreEvidence)
                        return;
                    const size_t count = std::min(headers.size(), options.MaxHeaderEvidencePerStore);
                    for (size_t index = 0; index < count; ++index)
                    {
                        const HeaderCandidate &header = headers[index];
                        const HeaderOutcomeRecord outcome =
                            index < outcomes.size() ? outcomes[index]
                                                    : HeaderOutcomeRecord{ObjectHeaderOutcome::NotEvaluated, fullScanBudget, -1};
                        ObjectHeaderEvidence evidence;
                        evidence.Base = header.Root;
                        evidence.ObjectsOffset = header.ObjectsOffset;
                        evidence.CountOffset = header.CountOffset;
                        evidence.Count = header.Count;
                        evidence.CountAtGate = outcome.CountAtGate;
                        evidence.MaxChunksOffset = header.MaxChunksOffset;
                        evidence.MaxChunks = header.MaxChunks;
                        evidence.NumChunksOffset = header.NumChunksOffset;
                        evidence.NumChunks = header.NumChunks;
                        evidence.MaxElementsOffset = header.MaxElementsOffset;
                        evidence.MaxElements = header.MaxElements;
                        evidence.Capacity = outcome.Capacity;
                        evidence.FullScanBudgetLeft = outcome.BudgetLeft;
                        evidence.Outcome = outcome.Outcome;
                        storeEvidence.Headers.push_back(std::move(evidence));
                    }
                };
                if (headerOverflow)
                {
                    ++result.HeaderOverflowStores;
                    captureHeaderEvidence({});
                    finishStoreEvidence("candidate-overflow");
                    continue;
                }
                if (headerStepExhausted)
                {
                    captureHeaderEvidence({});
                    finishStoreEvidence("header-budget-exhausted");
                    result.SeedBudgetExhausted = true;
                    processingBudgetExhausted = true;
                    break;
                }
                struct ValidatedHeader
                {
                    HeaderCandidate Header;
                    ScanStats Full;
                    int32_t CountAtGate = -1;
                };
                std::vector<ValidatedHeader> validated;
                std::vector<ValidatedHeader> observed;
                std::vector<HeaderOutcomeRecord> headerOutcomes;
                // 相同 store/item 形态共用物理扫描；chunk 映射不同的块长不能共用索引结论
                std::map<int32_t, int32_t> plans;
                for (const HeaderCandidate &header : headers)
                {
                    const int32_t key = store.Fixed ? 0 : header.ElementsPerChunk;
                    const int32_t planned = store.Fixed ? header.MaxElements
                                                        : static_cast<int32_t>(store.Chunks.size()) * key;
                    plans[key] = std::max(plans[key], planned);
                }
                std::map<int32_t, FullScanOutcome> scans;
                for (const auto &[elementsPerChunk, planned] : plans)
                {
                    FullScanOutcome scan = ScanFullStore(memory, store, planned, elementsPerChunk,
                                                         options.MaxSamples, fullScanBudget);
                    if (scan.BudgetLimited)
                        ++result.FullScanBudgetHits;
                    if (scan.ReadLimited || scan.Stats.ReadFailures != 0)
                        result.HeaderValidationIncomplete = true;
                    ObjectFullScanEvidence evidence;
                    evidence.Scanned = scan.Stats.Tested != 0;
                    evidence.Capacity = static_cast<int64_t>(scan.Stats.Tested);
                    evidence.PlannedCapacity = planned;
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
                        evidence.GateFailure = scan.ReadLimited ? "unreadable-store-extent" : GateFailureReason(scan.Stats);
                    if (storeEvidence.FullScans.size() < kMaxFullScanEvidence)
                        storeEvidence.FullScans.push_back(std::move(evidence));
                    ++storeEvidence.FullScanCount;
                    scans.emplace(elementsPerChunk, std::move(scan));
                }
                for (const HeaderCandidate &header : headers)
                {
                    const FullScanOutcome &scan = scans.at(store.Fixed ? 0 : header.ElementsPerChunk);
                    const int64_t scanned = static_cast<int64_t>(scan.Stats.Tested);
                    int32_t countAtGate = -1;
                    ObjectHeaderOutcome outcome = CheckHeaderSnapshot(memory, store, header, countAtGate);
                    if (outcome != ObjectHeaderOutcome::Validated)
                    {
                        result.HeaderValidationIncomplete = true;
                    }
                    else if (scan.Stats.DerivedCount > header.MaxElements)
                    {
                        outcome = ObjectHeaderOutcome::CapacityContradicted;
                    }
                    else if (scan.Stats.DerivedCount > countAtGate)
                    {
                        outcome = ObjectHeaderOutcome::DerivedExceedsCount;
                    }
                    else if (!scan.Complete())
                    {
                        outcome = scan.BudgetLimited ? ObjectHeaderOutcome::BudgetStarved : ObjectHeaderOutcome::ReadIncomplete;
                        observed.push_back({header, scan.Stats, countAtGate});
                    }
                    else if (!scan.Passed)
                    {
                        outcome = ObjectHeaderOutcome::FullScanRejected;
                    }
                    else if (store.Fixed && !header.HasFixedFieldOrder())
                    {
                        outcome = ObjectHeaderOutcome::FieldIdentityUnproven;
                        observed.push_back({header, scan.Stats, countAtGate});
                    }
                    else
                    {
                        validated.push_back({header, scan.Stats, countAtGate});
                    }
                    headerOutcomes.push_back({outcome, fullScanBudget, scanned, countAtGate});
                }
                captureHeaderEvidence(headerOutcomes);
                result.HeaderValidations += validated.size();
                const bool onlyObserved = validated.empty();
                if (onlyObserved)
                    validated = std::move(observed);
                if (validated.size() != 1)
                {
                    if (headers.empty())
                        finishStoreEvidence("no-header");
                    else if (validated.size() > 1)
                    {
                        result.ContractsAmbiguous = true;
                        bool equivalent = true;
                        for (size_t index = 1; index < validated.size(); ++index)
                            equivalent = equivalent && SameHeader(validated[index - 1].Header,
                                                                  validated[index].Header);
                        finishStoreEvidence(equivalent ? "equivalent-multiple" : "incompatible-multiple");
                    }
                    else
                    {
                        finishStoreEvidence("no-validated-header " + SummarizeHeaderOutcomes(headerOutcomes));
                    }
                    continue;
                }

                const ValidatedHeader &selected = validated.front();
                ObjectSeedEvidence seed = MakeSeedEvidence(store, selected.Header, selected.Full);
                UObjectLayoutContract uobject =
                    CalibrateUObject(memory, names, store, selected.Header, selected.Full, seed);

                ObjectArrayContract contract;
                contract.Root = selected.Header.Root;
                contract.State = !onlyObserved && names.Available() ? ContractState::Validated : ContractState::Observed;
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
                result.Contracts.push_back(std::move(contract));
                result.UObjectLayouts.push_back(std::move(uobject));
                if (result.Seeds.size() < options.MaxSeeds)
                    result.Seeds.push_back(std::move(seed));
                finishStoreEvidence(onlyObserved ? "observed-header" : "contract");
            }
        }

        if (result.RootsSkipped > 0)
            result.SeedBudgetExhausted = true;
        const ObjectArrayContract *validated = nullptr;
        for (const ObjectArrayContract &contract : result.Contracts)
        {
            if (validated && (validated->Root != contract.Root || !(validated->ObjectArray == contract.ObjectArray)))
                result.ContractsAmbiguous = true;
            if (!validated)
                validated = &contract;
        }
        if (result.BudgetExhausted || result.SeedBudgetExhausted || result.HeaderValidationIncomplete ||
            result.FullScanBudgetHits != 0 || result.HeaderOverflowStores != 0)
        {
            for (ObjectArrayContract &contract : result.Contracts)
            {
                if (contract.State == ContractState::Validated)
                    contract.State = ContractState::Observed;
            }
        }
        if (result.Contracts.size() > options.MaxCandidates)
        {
            result.ContractsOmitted = result.Contracts.size() - options.MaxCandidates;
            result.Contracts.resize(options.MaxCandidates);
        }
        return result;
    }
} // namespace nextdumper::analysis
