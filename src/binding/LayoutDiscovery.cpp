#include "nextdumper/binding/LayoutDiscovery.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <limits>
#include <optional>
#include <set>
#include <map>
#include <tuple>

#include "nextdumper/common/Hex.hpp"
#include "nextdumper/binding/LayoutProbes.hpp"

namespace nextdumper::binding
{
    namespace
    {
        using ::nextdumper::common::Hex;

        const char *RootTargetName(RootTarget target)
        {
            switch (target)
            {
            case RootTarget::Unknown:
                return "unknown";
            case RootTarget::GUObjectArray:
                return "guobjectarray";
            case RootTarget::ObjObjects:
                return "objobjects";
            case RootTarget::NamePool:
                return "namepool";
            }
            return "unknown";
        }

        std::optional<uintptr_t> Add(uintptr_t base, uintptr_t offset)
        {
            if (base > UINTPTR_MAX - offset)
                return std::nullopt;
            return base + offset;
        }

        std::optional<uintptr_t> Scaled(uintptr_t base, int32_t index, int32_t stride)
        {
            if (index < 0 || stride <= 0)
                return std::nullopt;
            const uintptr_t uIndex = static_cast<uintptr_t>(index);
            const uintptr_t uStride = static_cast<uintptr_t>(stride);
            if (uIndex != 0 && uStride > UINTPTR_MAX / uIndex)
                return std::nullopt;
            return Add(base, uIndex * uStride);
        }

        bool Overlaps(int32_t leftOffset, int32_t leftSize, int32_t rightOffset, int32_t rightSize)
        {
            return leftOffset < rightOffset + rightSize && rightOffset < leftOffset + leftSize;
        }

        constexpr int32_t kChunkPointerProbeBudget = 0x1000;
        int32_t CountChunkPrefix(const IMemorySource &memory, uintptr_t storage, const DecodePlan &decode,
                                 bool &probeLimitReached, bool &readIncomplete)
        {
            constexpr int32_t kWindowChunks = 64;
            int32_t prefix = 0;
            probeLimitReached = false;
            readIncomplete = false;
            for (int32_t base = 0; base < kChunkPointerProbeBudget; base += kWindowChunks)
            {
                std::array<uintptr_t, kWindowChunks> window{};
                const size_t bytes = static_cast<size_t>(kWindowChunks) * sizeof(uintptr_t);
                const auto windowAddress = Scaled(storage, base, static_cast<int32_t>(sizeof(uintptr_t)));
                if (!windowAddress)
                {
                    readIncomplete = true;
                    break;
                }
                const auto result = memory.ReadBytes(*windowAddress, window.data(), bytes);
                const size_t available = std::min(result.transferred, bytes) / sizeof(uintptr_t) * sizeof(uintptr_t);
                bool stopped = false;
                for (size_t index = 0; index * sizeof(uintptr_t) < available; ++index)
                {
                    if (decode.objectChunk(window[index], *windowAddress + index * sizeof(uintptr_t)) == 0)
                    {
                        stopped = true;
                        break;
                    }
                    prefix = base + static_cast<int32_t>(index) + 1;
                }
                if (stopped)
                    break;
                if (!result.Ok())
                {
                    readIncomplete = true;
                    break;
                }
            }
            probeLimitReached = prefix == kChunkPointerProbeBudget && !readIncomplete;
            return prefix;
        }

        bool ReadInt32(const IMemorySource &memory, uintptr_t address, int32_t &value)
        {
            return memory.Read(address, value);
        }

        bool ReadInt32Fresh(const IMemorySource &memory, uintptr_t address, int32_t &value)
        {
            return memory.ReadFreshBytes(address, &value, sizeof(value)).Ok();
        }

        std::string DescribeRawFields(const IMemorySource &memory, uintptr_t address, int32_t limit = 0x30)
        {
            std::string result;
            for (int32_t offset = 0; offset + static_cast<int32_t>(sizeof(int32_t)) <= limit; offset += 4)
            {
                int32_t value = 0;
                const auto fieldAddress = Add(address, static_cast<uintptr_t>(offset));
                result += " +" + std::to_string(offset) + "=";
                if (fieldAddress && ReadInt32(memory, *fieldAddress, value))
                    result += Hex(static_cast<uint32_t>(value));
                else
                    result += "unreadable";
            }
            return result;
        }

        bool IsReadablePointer(const IMemorySource &memory, uintptr_t pointer)
        {
            return pointer != 0 && memory.IsReadable(pointer, sizeof(uintptr_t));
        }

        bool IsLikelyObject(const IMemorySource &memory, uintptr_t object)
        {
            if (!IsReadablePointer(memory, object))
                return false;
            uintptr_t vtable = 0;
            uintptr_t firstFunction = 0;
            return memory.Read(object, vtable) && IsReadablePointer(memory, vtable) && memory.Read(vtable, firstFunction) &&
                   firstFunction != 0 && memory.IsExecutable(firstFunction, sizeof(uintptr_t));
        }

        std::vector<int32_t> InferNameArrayChunkShifts(const IMemorySource &memory, uintptr_t chunks,
                                                       int32_t slotStride, int32_t indexOffset,
                                                       const DecodePlan &decode)
        {
            constexpr uint64_t maxElementsPerChunk = uint64_t{1} << 24;
            constexpr size_t maxChunks = 8;
            constexpr size_t slotsPerChunk = 16;
            std::map<int32_t, size_t> witnesses;
            if (slotStride != static_cast<int32_t>(sizeof(uintptr_t)) || indexOffset < 0)
                return {};

            for (size_t chunkIndex = 1; chunkIndex < maxChunks; ++chunkIndex)
            {
                const auto chunkSlot = Scaled(chunks, static_cast<int32_t>(chunkIndex),
                                              static_cast<int32_t>(sizeof(uintptr_t)));
                uintptr_t rawChunk = 0;
                if (!chunkSlot || !memory.Read(*chunkSlot, rawChunk))
                    break;
                const uintptr_t chunk = decode.nameChunks(rawChunk, *chunkSlot);
                if (chunk == 0)
                    break;
                if (!IsReadablePointer(memory, chunk))
                    continue;

                for (size_t within = 0; within < slotsPerChunk; ++within)
                {
                    const auto entrySlot = Scaled(chunk, static_cast<int32_t>(within), slotStride);
                    uintptr_t rawEntry = 0;
                    if (!entrySlot || !memory.Read(*entrySlot, rawEntry))
                        break;
                    const uintptr_t entry = decode.nameEntry(rawEntry, *entrySlot);
                    if (entry == 0)
                        continue;
                    const auto indexAddress = Add(entry, static_cast<uintptr_t>(indexOffset));
                    uint32_t rawIndex = 0;
                    if (!indexAddress || !memory.Read(*indexAddress, rawIndex))
                        continue;
                    const uint64_t reported = decode.nameEntryIndex(rawIndex, *indexAddress) >> 1;
                    if (reported < within)
                        continue;
                    const uint64_t difference = reported - within;
                    if (difference % chunkIndex != 0)
                        continue;
                    const uint64_t elementsPerChunk = difference / chunkIndex;
                    if (!std::has_single_bit(elementsPerChunk) || elementsPerChunk < 256 ||
                        elementsPerChunk > maxElementsPerChunk)
                        continue;
                    ++witnesses[static_cast<int32_t>(std::countr_zero(elementsPerChunk))];
                }
            }

            std::vector<int32_t> shifts;
            for (const auto &[shift, count] : witnesses)
                if (count >= 2)
                    shifts.push_back(shift);
            return shifts;
        }

        // AddSingle/AddRange 先递增 NumElements 再返回索引，调用方随后才填充该槽位，FreeUObjectIndex 只清空槽位，从不回退计数
        // 因此任何已解析对象的槽位必然满足 index < NumElements
        // 反过来，若在 [count, capacity)，内找到可解析对象，则该 count 不可能是 NumElements
        // 返回的是采样到的最大已解析下标，不是窗口内真实最大值
        // 返回下标而非直接下结论，是因为调用方必须用探测之后重读的 count 比较
        // 探测期间数组可能继续增长，旧快照会把正常增长误判成矛盾
        int64_t MaxResolvedIndexAbove(const IMemorySource &memory, const DecodePlan &decode,
                                      uintptr_t storage, int32_t chunkPrefix, int32_t elementsPerChunk,
                                      int32_t stride, bool packed, int32_t objectOffset, int32_t count)
        {
            constexpr int32_t kDenseProbes = 64;
            constexpr int32_t kTailProbes = 8;
            if (chunkPrefix <= 0 || elementsPerChunk <= 0 || count < 0)
                return -1;
            const int64_t capacity = static_cast<int64_t>(chunkPrefix) * elementsPerChunk;
            if (count >= capacity)
                return -1;

            int64_t highest = -1;
            const auto probeIndex = [&](int64_t index)
            {
                if (index < count || index >= capacity)
                    return;
                const int32_t chunkIndex = static_cast<int32_t>(index / elementsPerChunk);
                const int32_t withinChunk = static_cast<int32_t>(index % elementsPerChunk);
                const auto chunkSlot = Scaled(storage, chunkIndex, static_cast<int32_t>(sizeof(uintptr_t)));
                if (!chunkSlot)
                    return;
                uintptr_t rawChunk = 0;
                if (!memory.Read(*chunkSlot, rawChunk))
                    return;
                const uintptr_t chunk = decode.objectChunk(rawChunk, *chunkSlot);
                if (chunk == 0)
                    return;
                const auto item = Scaled(chunk, withinChunk, stride);
                if (!item)
                    return;
                const auto objectSlot = Add(*item, static_cast<uintptr_t>(objectOffset));
                uintptr_t rawObject = 0;
                if (!objectSlot || !memory.Read(*objectSlot, rawObject))
                    return;
                const uintptr_t object = decode.objectPointer(UnpackObjectItemPointer(rawObject, packed), *objectSlot);
                if (object != 0 && IsLikelyObject(memory, object))
                    highest = std::max(highest, index);
            };

            for (int32_t probe = 0; probe < kDenseProbes; ++probe)
                probeIndex(static_cast<int64_t>(count) + probe);
            for (int64_t step = kDenseProbes; step < capacity; step *= 2)
                probeIndex(static_cast<int64_t>(count) + step);
            for (int32_t probe = 0; probe < kTailProbes; ++probe)
                probeIndex(capacity - 1 - probe);
            return highest;
        }

        // elementsPerChunk 决定了 index -> (chunk, within) 的映射，因此可以只用 item 数据检验
        // 取 chunk 1 起始处的若干槽位，凡能解析到对象的，其 InternalIndex 必须等于 elementsPerChunk + 槽内偏移
        // 若出现不符，则 elementsPerChunk 必错
        // 本函数只用于否决，不作为接受依据，所以无法判定时必须放行给下游探针
        bool ChunkBoundaryContradicted(const IMemorySource &memory, const DecodePlan &decode,
                                       uintptr_t storage, int32_t chunkPrefix, int32_t elementsPerChunk,
                                       int32_t stride, int32_t objectOffset, int32_t indexOffset, bool packed)
        {
            constexpr int32_t kBoundaryProbes = 8;
            if (chunkPrefix < 2 || elementsPerChunk <= 0 || stride <= 0 || indexOffset < 0)
                return false;
            const auto chunkSlot = Scaled(storage, 1, static_cast<int32_t>(sizeof(uintptr_t)));
            if (!chunkSlot)
                return false;
            uintptr_t rawChunk = 0;
            if (!memory.Read(*chunkSlot, rawChunk))
                return false;
            const uintptr_t chunk = decode.objectChunk(rawChunk, *chunkSlot);
            if (chunk == 0)
                return false;
            for (int32_t withinChunk = 0; withinChunk < kBoundaryProbes; ++withinChunk)
            {
                const int32_t index = elementsPerChunk + withinChunk;
                const auto item = Scaled(chunk, withinChunk, stride);
                if (!item)
                    return false;
                const auto objectSlot = Add(*item, static_cast<uintptr_t>(objectOffset));
                uintptr_t rawObject = 0;
                if (!objectSlot || !memory.Read(*objectSlot, rawObject))
                    continue;
                const uintptr_t object = decode.objectPointer(UnpackObjectItemPointer(rawObject, packed), *objectSlot);
                if (object == 0 || !IsLikelyObject(memory, object))
                    continue;
                const auto indexAddress = Add(object, static_cast<uintptr_t>(indexOffset));
                int32_t reported = 0;
                if (!indexAddress || !memory.Read(*indexAddress, reported))
                    continue;
                if (decode.objectIndex(reported, *indexAddress) != index)
                    return true;
            }
            return false;
        }

        void AddUniqueObjectCandidate(std::vector<std::pair<ObjectContainerLayout, double>> &out,
                                      ObjectContainerLayout layout,
                                      double confidence,
                                      int32_t maxCandidates,
                                      bool &candidateOverflow)
        {
            for (const auto &[existing, score] : out)
            {
                (void)score;
                if (existing.kind == layout.kind && existing.objectsOffset == layout.objectsOffset &&
                    existing.numElementsOffset == layout.numElementsOffset &&
                    existing.maxElementsOffset == layout.maxElementsOffset &&
                    existing.maxChunksOffset == layout.maxChunksOffset &&
                    existing.numChunksOffset == layout.numChunksOffset &&
                    existing.elementsPerChunk == layout.elementsPerChunk &&
                    existing.itemObjectOffset == layout.itemObjectOffset && existing.itemStride == layout.itemStride &&
                    existing.itemIndexOffset == layout.itemIndexOffset && existing.packedPointers == layout.packedPointers)
                    return;
            }
            out.emplace_back(std::move(layout), confidence);
            std::sort(out.begin(), out.end(), [](const auto &left, const auto &right)
                      { return left.second > right.second; });
            if (static_cast<int32_t>(out.size()) > maxCandidates)
            {
                candidateOverflow = true;
                out.resize(static_cast<size_t>(maxCandidates));
            }
        }
    } // namespace

    bool ObjectLayoutDiscovery::ReadPointer(uintptr_t address, uintptr_t &value) const
    {
        return memory_.Read(address, value);
    }

    bool ObjectLayoutDiscovery::ReadItemObject(uintptr_t item,
                                               int32_t objectOffset,
                                               bool packed,
                                               const DecodePlan &decode,
                                               uintptr_t &object) const
    {
        const auto slot = Add(item, static_cast<uintptr_t>(objectOffset));
        if (!slot || !ReadPointer(*slot, object))
            return false;
        object = decode.objectPointer(UnpackObjectItemPointer(object, packed), *slot);
        return object == 0 || IsLikelyObject(memory_, object);
    }

    bool ObjectLayoutDiscovery::DiscoverItemShape(uintptr_t storage,
                                                  bool chunked,
                                                  bool packed,
                                                  int32_t elementsPerChunk,
                                                  const DecodePlan &decode,
                                                  int32_t &objectOffset,
                                                  int32_t &itemStride,
                                                  int32_t &indexOffset,
                                                  double &confidence) const
    {
        uintptr_t firstStorage = storage;
        if (chunked)
        {
            if (!ReadPointer(storage, firstStorage))
                return false;
            firstStorage = decode.objectChunk(firstStorage, storage);
            if (!IsReadablePointer(memory_, firstStorage))
                return false;
        }

        constexpr std::array<int32_t, 8> samples = {1, 4, 8, 20, 50, 100, 250, 500};
        for (int32_t candidateObjectOffset = 0; candidateObjectOffset <= 0x30; candidateObjectOffset += 4)
        {
            for (int32_t candidateStride = 8; candidateStride <= 0x40; candidateStride += 4)
            {
                std::vector<std::pair<int32_t, uintptr_t>> objects;
                for (int32_t index : samples)
                {
                    if (chunked && elementsPerChunk <= 0)
                        continue;
                    const int32_t localIndex = chunked ? index % elementsPerChunk : index;
                    const auto item = Scaled(firstStorage, localIndex, candidateStride);
                    if (!item)
                        continue;
                    uintptr_t object = 0;
                    if (!ReadItemObject(*item, candidateObjectOffset, packed, decode, object) || object == 0)
                        continue;
                    objects.emplace_back(index, object);
                }

                if (objects.size() < 3)
                    continue;

                for (int32_t candidateIndexOffset = 0; candidateIndexOffset <= 0x80 - 4; candidateIndexOffset += 4)
                {
                    size_t matches = 0;
                    for (const auto &[index, object] : objects)
                    {
                        int32_t reported = 0;
                        const auto address = Add(object, static_cast<uintptr_t>(candidateIndexOffset));
                        if (address && ReadInt32(memory_, *address, reported) &&
                            decode.objectIndex(reported, *address) == index)
                            ++matches;
                    }
                    if (matches < 3)
                        continue;

                    objectOffset = candidateObjectOffset;
                    itemStride = candidateStride;
                    indexOffset = candidateIndexOffset;
                    confidence = static_cast<double>(matches) / static_cast<double>(objects.size());
                    return true;
                }
            }
        }
        return false;
    }

    ObjectLayoutDiscoveryResult ObjectLayoutDiscovery::Discover(
        uintptr_t root,
        const DecodePlan &decode,
        int32_t maxCandidates) const
    {
        ObjectLayoutDiscoveryResult result;
        if (root == 0 || maxCandidates <= 0 || !memory_.IsReadable(root, 0x40))
            return result;

        constexpr int32_t headerBytes = 0x40;

        struct Shape
        {
            bool valid = false;
            int32_t objectOffset = -1;
            int32_t stride = -1;
            int32_t indexOffset = -1;
            double confidence = 0;
        };
        std::map<std::tuple<uintptr_t, bool, bool, int32_t>, Shape> shapes;
        const auto shapeFor = [&](uintptr_t storage, bool chunked, bool packed, int32_t elementsPerChunk) -> const Shape &
        {
            const auto key = std::make_tuple(storage, chunked, packed, elementsPerChunk);
            auto [at, inserted] = shapes.try_emplace(key);
            if (inserted)
                at->second.valid = DiscoverItemShape(storage, chunked, packed, elementsPerChunk, decode,
                                                     at->second.objectOffset, at->second.stride,
                                                     at->second.indexOffset, at->second.confidence);
            return at->second;
        };

        constexpr size_t kMaxDiscoveryEvidence = 8;
        size_t chunkEvidence = 0;
        struct ChunkFacts
        {
            int32_t prefix = 0;
            bool probeLimitReached = false;
            bool readIncomplete = false;
            std::vector<int32_t> matchingOffsets;
        };
        std::map<uintptr_t, ChunkFacts> chunkFacts;
        const auto chunkFactsFor = [&](uintptr_t storage) -> const ChunkFacts &
        {
            const auto cached = chunkFacts.find(storage);
            if (cached != chunkFacts.end())
                return cached->second;
            ChunkFacts facts;
            facts.prefix = CountChunkPrefix(memory_, storage, decode, facts.probeLimitReached, facts.readIncomplete);
            if (facts.prefix > 0)
            {
                for (int32_t offset = 0; offset <= headerBytes - static_cast<int32_t>(sizeof(int32_t)); offset += 4)
                {
                    int32_t value = 0;
                    if (!ReadInt32(memory_, root + static_cast<uintptr_t>(offset), value))
                        continue;
                    value = decode.objectCount(value, root + static_cast<uintptr_t>(offset));
                    if (value != facts.prefix)
                        continue;
                    facts.matchingOffsets.push_back(offset);
                }
            }
            return chunkFacts.emplace(storage, std::move(facts)).first->second;
        };

        std::map<std::tuple<uintptr_t, int32_t, int32_t, int32_t, bool, int32_t>, int64_t> resolvedCache;
        const auto sampledAboveFor = [&](uintptr_t storage, int32_t chunkPrefix, int32_t elementsPerChunk,
                                         const Shape &shape, bool packed, int32_t count) -> int64_t
        {
            const auto key = std::make_tuple(storage, elementsPerChunk, shape.stride, shape.objectOffset, packed, count);
            const auto cached = resolvedCache.find(key);
            if (cached != resolvedCache.end())
                return cached->second;
            const int64_t highest = MaxResolvedIndexAbove(memory_, decode, storage, chunkPrefix, elementsPerChunk,
                                                          shape.stride, packed, shape.objectOffset, count);
            return resolvedCache.emplace(key, highest).first->second;
        };

        constexpr size_t kMaxFixedBoundaryProbes = 4096;
        constexpr size_t kMaxFixedCandidates = 8192;
        struct FixedCandidate
        {
            int32_t objectsOffset = -1;
            int32_t countOffset = -1;
            int32_t capacityOffset = -1;
            int32_t count = 0;
            int32_t capacity = 0;
            double score = 0.0;
            bool standardFields = false;
        };
        using FixedShapeKey = std::tuple<uintptr_t, int32_t, int32_t, int32_t, bool>;
        struct FixedProbeGroup
        {
            std::vector<FixedCandidate> candidates;
        };
        std::map<FixedShapeKey, FixedProbeGroup> fixedGroups;
        std::set<int32_t> fixedStorageOffsets;
        std::set<int32_t> fixedCountOffsets;
        std::set<int32_t> fixedCapacityOffsets;
        size_t fixedCandidateCount = 0;
        const uint64_t fixedGeneration = memory_.AddressSpaceGeneration();
        std::array<uint8_t, headerBytes> fixedInitialHeader{};
        const bool fixedHeaderReadable =
            memory_.ReadFreshBytes(root, fixedInitialHeader.data(), fixedInitialHeader.size()).Ok();
        const auto readHeaderInt = [&](int32_t offset, int32_t &value)
        {
            if (offset < 0 || offset > headerBytes - static_cast<int32_t>(sizeof(value)))
                return false;
            std::memcpy(&value, fixedInitialHeader.data() + offset, sizeof(value));
            return true;
        };
        if (fixedHeaderReadable)
        {
            for (int32_t pointerOffset = 0;
                 pointerOffset <= headerBytes - static_cast<int32_t>(sizeof(uintptr_t)) && !result.candidateOverflow;
                 pointerOffset += 4)
            {
                uintptr_t rawStorage = 0;
                std::memcpy(&rawStorage, fixedInitialHeader.data() + pointerOffset, sizeof(rawStorage));
                const uintptr_t storage = decode.objectStorage(rawStorage, root + static_cast<uintptr_t>(pointerOffset));
                if (!IsReadablePointer(memory_, storage))
                    continue;

                for (int packed = 0; packed <= (sizeof(uintptr_t) == 8 ? 1 : 0) && !result.candidateOverflow; ++packed)
                {
                    const Shape &shape = shapeFor(storage, false, packed != 0, 0);
                    if (!shape.valid)
                        continue;
                    const FixedShapeKey key = std::make_tuple(storage, shape.stride, shape.objectOffset,
                                                              shape.indexOffset, packed != 0);
                    for (int32_t countOffset = 0;
                         countOffset <= headerBytes - static_cast<int32_t>(sizeof(int32_t)) && !result.candidateOverflow;
                         countOffset += 4)
                    {
                        if (Overlaps(countOffset, static_cast<int32_t>(sizeof(int32_t)), pointerOffset,
                                     static_cast<int32_t>(sizeof(uintptr_t))))
                            continue;
                        int32_t rawCount = 0;
                        if (!readHeaderInt(countOffset, rawCount))
                            continue;
                        const int32_t count = decode.objectCount(rawCount, root + static_cast<uintptr_t>(countOffset));
                        if (count < 64 || count > 0x08000000)
                            continue;

                        for (int32_t capacityOffset = 0;
                             capacityOffset <= headerBytes - static_cast<int32_t>(sizeof(int32_t)); capacityOffset += 4)
                        {
                            if (capacityOffset == countOffset ||
                                Overlaps(capacityOffset, static_cast<int32_t>(sizeof(int32_t)), pointerOffset,
                                         static_cast<int32_t>(sizeof(uintptr_t))))
                                continue;
                            int32_t rawCapacity = 0;
                            if (!readHeaderInt(capacityOffset, rawCapacity))
                                continue;
                            const int32_t capacity = decode.objectCount(
                                rawCapacity, root + static_cast<uintptr_t>(capacityOffset));
                            if (capacity < count || capacity > 0x08000000)
                                continue;

                            const bool standardFields =
                                capacityOffset == pointerOffset + static_cast<int32_t>(sizeof(uintptr_t)) &&
                                countOffset == capacityOffset + static_cast<int32_t>(sizeof(int32_t));
                            FixedProbeGroup &group = fixedGroups[key];
                            const bool duplicate = std::any_of(
                                group.candidates.begin(), group.candidates.end(),
                                [&](const FixedCandidate &candidate)
                                {
                                    return candidate.objectsOffset == pointerOffset &&
                                           candidate.countOffset == countOffset &&
                                           candidate.capacityOffset == capacityOffset;
                                });
                            if (duplicate)
                                continue;
                            if (fixedCandidateCount >= kMaxFixedCandidates)
                            {
                                result.candidateOverflow = true;
                                break;
                            }

                            group.candidates.push_back({pointerOffset, countOffset, capacityOffset,
                                                        count, capacity, 0.30 + 0.70 * shape.confidence,
                                                        standardFields});
                            ++fixedCandidateCount;
                            if (standardFields)
                            {
                                fixedStorageOffsets.insert(pointerOffset);
                                fixedCountOffsets.insert(countOffset);
                                fixedCapacityOffsets.insert(capacityOffset);
                            }
                        }
                    }
                }
            }

            size_t fixedEvidence = 0;
            const auto addFixedEvidence = [&](std::string line)
            {
                if (fixedEvidence < kMaxDiscoveryEvidence)
                {
                    result.Evidence.push_back(std::move(line));
                    ++fixedEvidence;
                }
            };
            size_t totalFixedProbes = 0;
            std::vector<std::pair<ObjectContainerLayout, double>> standardFixedLayouts;
            for (const auto &[key, group] : fixedGroups)
            {
                if (group.candidates.empty())
                    continue;
                const uintptr_t storage = std::get<0>(key);
                const int32_t itemStride = std::get<1>(key);
                const int32_t objectOffset = std::get<2>(key);
                const int32_t indexOffset = std::get<3>(key);
                const bool packed = std::get<4>(key);
                std::set<int32_t> probeIndices;
                const int32_t maxCapacity = std::max_element(
                                                group.candidates.begin(), group.candidates.end(),
                                                [](const FixedCandidate &left, const FixedCandidate &right)
                                                { return left.capacity < right.capacity; })
                                                ->capacity;
                bool planTruncated = false;
                const auto addProbe = [&](int64_t index)
                {
                    if (index < 0 || index >= maxCapacity || planTruncated)
                        return;
                    const int32_t sample = static_cast<int32_t>(index);
                    if (probeIndices.find(sample) != probeIndices.end())
                        return;
                    if (probeIndices.size() >= kMaxFixedBoundaryProbes)
                    {
                        planTruncated = true;
                        return;
                    }
                    probeIndices.insert(sample);
                };
                addProbe(0);
                for (int32_t index = 1; index < std::min<int32_t>(64, maxCapacity) && !planTruncated; ++index)
                    addProbe(index);
                for (const FixedCandidate &candidate : group.candidates)
                {
                    for (int32_t delta = -8; delta <= 64 && !planTruncated; ++delta)
                        addProbe(static_cast<int64_t>(candidate.count) + delta);
                    for (int64_t step = 64; static_cast<int64_t>(candidate.count) + step < candidate.capacity && !planTruncated;
                         step *= 2)
                        addProbe(static_cast<int64_t>(candidate.count) + step);
                    for (int32_t delta = -8; delta <= 64 && !planTruncated; ++delta)
                        addProbe(static_cast<int64_t>(candidate.capacity) + delta);
                    for (int64_t step = 64; static_cast<int64_t>(candidate.capacity) + step < maxCapacity && !planTruncated;
                         step *= 2)
                        addProbe(static_cast<int64_t>(candidate.capacity) + step);
                }

                if (planTruncated || probeIndices.size() > kMaxFixedBoundaryProbes - totalFixedProbes)
                {
                    result.fixedProbeIncomplete = true;
                    addFixedEvidence("fixed store=" + Hex(storage) + " status=field-identity-unproven reason=probe-budget");
                    continue;
                }
                totalFixedProbes += probeIndices.size();

                enum class ProbeState : uint8_t
                {
                    Empty,
                    Resolved,
                    Unreadable,
                    IndexMismatch,
                };
                std::map<int32_t, ProbeState> probeStates;
                std::set<int32_t> resolvedIndices;
                for (const int32_t index : probeIndices)
                {
                    const auto item = Scaled(storage, index, itemStride);
                    uintptr_t object = 0;
                    if (!item || !ReadItemObject(*item, objectOffset, packed, decode, object))
                    {
                        probeStates.emplace(index, ProbeState::Unreadable);
                        continue;
                    }
                    if (object == 0)
                    {
                        probeStates.emplace(index, ProbeState::Empty);
                        continue;
                    }
                    const auto indexAddress = Add(object, static_cast<uintptr_t>(indexOffset));
                    int32_t rawIndex = 0;
                    if (!indexAddress || !ReadInt32(memory_, *indexAddress, rawIndex))
                    {
                        probeStates.emplace(index, ProbeState::Unreadable);
                        continue;
                    }
                    if (decode.objectIndex(rawIndex, *indexAddress) != index)
                    {
                        probeStates.emplace(index, ProbeState::IndexMismatch);
                        continue;
                    }
                    probeStates.emplace(index, ProbeState::Resolved);
                    resolvedIndices.insert(index);
                }

                for (const FixedCandidate &candidate : group.candidates)
                {
                    const auto firstResolvedAtOrAbove = [&](int32_t bound)
                    {
                        const auto found = resolvedIndices.lower_bound(bound);
                        return found == resolvedIndices.end() ? -1 : *found;
                    };
                    const int32_t countContradiction = firstResolvedAtOrAbove(candidate.count);
                    const int32_t capacityContradiction = firstResolvedAtOrAbove(candidate.capacity);
                    if (countContradiction >= 0 || capacityContradiction >= 0)
                    {
                        addFixedEvidence("fixed count_offset=" + std::to_string(candidate.countOffset) +
                                         " count=" + std::to_string(candidate.count) +
                                         " capacity_offset=" + std::to_string(candidate.capacityOffset) +
                                         " capacity=" + std::to_string(candidate.capacity) +
                                         " status=rejected reason=" +
                                         (countContradiction >= 0 ? "count-boundary index=" + std::to_string(countContradiction)
                                                                  : "capacity-boundary index=" + std::to_string(capacityContradiction)));
                        continue;
                    }

                    if (!candidate.standardFields)
                    {
                        addFixedEvidence("fixed count_offset=" + std::to_string(candidate.countOffset) +
                                         " count=" + std::to_string(candidate.count) +
                                         " capacity_offset=" + std::to_string(candidate.capacityOffset) +
                                         " capacity=" + std::to_string(candidate.capacity) +
                                         " status=field-identity-unproven");
                        continue;
                    }

                    const auto unreadable = std::find_if(
                        probeStates.begin(), probeStates.lower_bound(candidate.capacity),
                        [](const auto &entry)
                        { return entry.second == ProbeState::Unreadable || entry.second == ProbeState::IndexMismatch; });
                    if (unreadable != probeStates.lower_bound(candidate.capacity))
                    {
                        result.fixedProbeIncomplete = true;
                        addFixedEvidence("fixed count=" + std::to_string(candidate.count) +
                                         " capacity=" + std::to_string(candidate.capacity) +
                                         " status=rejected reason=probe-incomplete index=" +
                                         std::to_string(unreadable->first));
                        continue;
                    }
                    ObjectContainerLayout layout;
                    layout.kind = ObjectContainerKind::Fixed;
                    layout.objectsOffset = candidate.objectsOffset;
                    layout.numElementsOffset = candidate.countOffset;
                    layout.maxElementsOffset = candidate.capacityOffset;
                    layout.itemObjectOffset = objectOffset;
                    layout.itemStride = itemStride;
                    layout.itemIndexOffset = indexOffset;
                    layout.packedPointers = packed;
                    standardFixedLayouts.emplace_back(std::move(layout), candidate.score);
                    addFixedEvidence("fixed count_offset=" + std::to_string(candidate.countOffset) +
                                     " count=" + std::to_string(candidate.count) +
                                     " capacity_offset=" + std::to_string(candidate.capacityOffset) +
                                     " capacity=" + std::to_string(candidate.capacity) +
                                     " probes=" + std::to_string(probeIndices.size()) +
                                     " resolved=" + std::to_string(resolvedIndices.size()) +
                                     " status=standard-relative-candidate");
                }
            }

            if (!fixedGroups.empty())
            {
                std::array<uint8_t, headerBytes> fixedFinalHeader{};
                const bool finalHeaderReadable =
                    memory_.ReadFreshBytes(root, fixedFinalHeader.data(), fixedFinalHeader.size()).Ok();
                bool stable = finalHeaderReadable && memory_.AddressSpaceGeneration() == fixedGeneration;
                const auto sameField = [&](int32_t offset, size_t size)
                {
                    return std::memcmp(fixedInitialHeader.data() + offset,
                                       fixedFinalHeader.data() + offset, size) == 0;
                };
                for (const int32_t offset : fixedStorageOffsets)
                    stable = stable && sameField(offset, sizeof(uintptr_t));
                for (const int32_t offset : fixedCountOffsets)
                    stable = stable && sameField(offset, sizeof(int32_t));
                for (const int32_t offset : fixedCapacityOffsets)
                    stable = stable && sameField(offset, sizeof(int32_t));
                if (!stable)
                {
                    result.fixedProbeIncomplete = true;
                    addFixedEvidence("fixed status=rejected reason=snapshot-changed");
                }
                else
                {
                    for (auto &[layout, score] : standardFixedLayouts)
                        AddUniqueObjectCandidate(result.Layouts, std::move(layout), score, maxCandidates,
                                                 result.candidateOverflow);
                }
            }
        }
        else
        {
            result.fixedProbeIncomplete = true;
            result.Evidence.push_back("fixed status=unavailable reason=header-snapshot-unreadable");
        }
        if (result.candidateOverflow)
            result.Evidence.push_back("fixed status=truncated reason=candidate-overflow");

        for (int32_t pointerOffset = 0; pointerOffset <= headerBytes - static_cast<int32_t>(sizeof(uintptr_t)); pointerOffset += 4)
        {
            uintptr_t rawStorage = 0;
            if (!ReadPointer(root + static_cast<uintptr_t>(pointerOffset), rawStorage))
                continue;
            const uintptr_t storage = decode.objectStorage(rawStorage, root + static_cast<uintptr_t>(pointerOffset));
            if (!IsReadablePointer(memory_, storage))
                continue;

            for (int32_t countOffset = 0; countOffset <= headerBytes - static_cast<int32_t>(sizeof(int32_t)); countOffset += 4)
            {
                int32_t count = 0;
                if (!ReadInt32(memory_, root + static_cast<uintptr_t>(countOffset), count))
                    continue;
                count = decode.objectCount(count, root + static_cast<uintptr_t>(countOffset));
                if (count < 64 || count > 0x08000000)
                    continue;

                for (int32_t maxElementsOffset = 0; maxElementsOffset <= headerBytes - static_cast<int32_t>(sizeof(int32_t)); maxElementsOffset += 4)
                {
                    int32_t maxElements = 0;
                    if (!ReadInt32(memory_, root + static_cast<uintptr_t>(maxElementsOffset), maxElements))
                        continue;
                    maxElements = decode.objectCount(maxElements, root + static_cast<uintptr_t>(maxElementsOffset));
                    if (maxElements < count || maxElements > 0x08000000)
                        continue;

                    for (int32_t maxChunksOffset = 0; maxChunksOffset <= headerBytes - static_cast<int32_t>(sizeof(int32_t)); maxChunksOffset += 4)
                    {
                        int32_t maxChunks = 0;
                        const uintptr_t maxChunksAddress = root + static_cast<uintptr_t>(maxChunksOffset);
                        if (!ReadInt32(memory_, maxChunksAddress, maxChunks))
                            continue;
                        maxChunks = decode.objectCount(maxChunks, maxChunksAddress);
                        if (maxChunks <= 0 || maxElements % maxChunks != 0)
                            continue;
                        const int32_t elementsPerChunk = maxElements / maxChunks;
                        // NumChunks must be an independent field equal to the observed chunk prefix.
                        const ChunkFacts &facts = chunkFactsFor(storage);
                        if (elementsPerChunk <= 0 || facts.prefix <= 0 || facts.prefix > maxChunks)
                            continue;
                        if ((facts.readIncomplete || facts.probeLimitReached) && facts.prefix < maxChunks)
                        {
                            bool viable = false;
                            for (int packed = 0; packed <= (sizeof(uintptr_t) == 8 ? 1 : 0); ++packed)
                                viable = shapeFor(storage, true, packed != 0, elementsPerChunk).valid || viable;
                            const bool hasCountField = std::any_of(facts.matchingOffsets.begin(), facts.matchingOffsets.end(),
                                                                   [&](int32_t offset)
                                                                   {
                                                                       constexpr int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
                                                                       return !Overlaps(pointerOffset, pointerSize, countOffset, 4) &&
                                                                              !Overlaps(pointerOffset, pointerSize, maxElementsOffset, 4) &&
                                                                              !Overlaps(pointerOffset, pointerSize, maxChunksOffset, 4) &&
                                                                              !Overlaps(pointerOffset, pointerSize, offset, 4) &&
                                                                              countOffset != maxElementsOffset &&
                                                                              countOffset != maxChunksOffset && countOffset != offset &&
                                                                              maxElementsOffset != maxChunksOffset &&
                                                                              maxElementsOffset != offset && maxChunksOffset != offset;
                                                                   });
                            if (viable && hasCountField)
                            {
                                result.chunkProbeIncomplete = true;
                                if (chunkEvidence++ < kMaxDiscoveryEvidence)
                                    result.Evidence.push_back("chunked status=incomplete reason=chunk-prefix-probe"
                                                              " observed=" +
                                                              std::to_string(facts.prefix) +
                                                              " probe_limit=" + std::to_string(facts.probeLimitReached) +
                                                              " read_incomplete=" + std::to_string(facts.readIncomplete));
                            }
                            continue;
                        }
                        if (static_cast<int64_t>(facts.prefix) * elementsPerChunk < count)
                            continue;
                        for (const int32_t numChunksOffset : facts.matchingOffsets)
                        {
                            // 字段必须互不重叠，否则同一段字节会被当成两个语义
                            constexpr int32_t wordSize = static_cast<int32_t>(sizeof(int32_t));
                            constexpr int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
                            const std::array<int32_t, 5> fieldOffsets = {
                                pointerOffset, countOffset, maxElementsOffset, maxChunksOffset, numChunksOffset};
                            bool distinct = true;
                            for (size_t index = 0; index < fieldOffsets.size() && distinct; ++index)
                            {
                                const int32_t leftSize = index == 0 ? pointerSize : wordSize;
                                for (size_t other = index + 1; other < fieldOffsets.size(); ++other)
                                {
                                    const int32_t rightSize = other == 0 ? pointerSize : wordSize;
                                    distinct = distinct && !Overlaps(fieldOffsets[index], leftSize,
                                                                     fieldOffsets[other], rightSize);
                                }
                            }
                            if (!distinct)
                                continue;

                            for (int packed = 0; packed <= (sizeof(uintptr_t) == 8 ? 1 : 0); ++packed)
                            {
                                const auto &chunkShape = shapeFor(storage, true, packed != 0, elementsPerChunk);
                                if (!chunkShape.valid)
                                    continue;

                                if (ChunkBoundaryContradicted(memory_, decode, storage, facts.prefix, elementsPerChunk,
                                                              chunkShape.stride, chunkShape.objectOffset,
                                                              chunkShape.indexOffset, packed != 0))
                                {
                                    if (chunkEvidence < kMaxDiscoveryEvidence)
                                    {
                                        ++chunkEvidence;
                                        result.Evidence.push_back(
                                            "chunked candidate objects=" + std::to_string(pointerOffset) +
                                            " count=" + std::to_string(countOffset) +
                                            " max_elements=" + std::to_string(maxElementsOffset) +
                                            " max_chunks=" + std::to_string(maxChunksOffset) +
                                            " num_chunks=" + std::to_string(numChunksOffset) +
                                            " status=rejected reason=chunk-boundary-contradicted"
                                            " elements_per_chunk=" +
                                            std::to_string(elementsPerChunk));
                                    }
                                    break;
                                }

                                // 计数下界校验：先探测 [count, capacity) 是否已有对象，再重读 count
                                // 必须用探测后的重读值比较，活进程在探测窗口内仍会分配
                                // 拿探测前的快照比较会把正常增长判成矛盾
                                const int64_t highest = sampledAboveFor(
                                    storage, facts.prefix, elementsPerChunk, chunkShape, packed != 0, count);
                                if (highest >= 0)
                                {
                                    int32_t countAfterProbe = 0;
                                    const auto countAddress = Add(root, static_cast<uintptr_t>(countOffset));
                                    if (!countAddress || !ReadInt32Fresh(memory_, *countAddress, countAfterProbe))
                                    {
                                        result.chunkProbeIncomplete = true;
                                        if (chunkEvidence < kMaxDiscoveryEvidence)
                                        {
                                            ++chunkEvidence;
                                            result.Evidence.push_back(
                                                "chunked candidate objects=" + std::to_string(pointerOffset) +
                                                " count=" + std::to_string(countOffset) +
                                                " status=incomplete reason=count-fresh-read-failed");
                                        }
                                        continue;
                                    }
                                    countAfterProbe = decode.objectCount(countAfterProbe, *countAddress);
                                    if (countAfterProbe < count || countAfterProbe <= 0)
                                    {
                                        result.chunkProbeIncomplete = true;
                                        if (chunkEvidence < kMaxDiscoveryEvidence)
                                        {
                                            ++chunkEvidence;
                                            result.Evidence.push_back(
                                                "chunked candidate objects=" + std::to_string(pointerOffset) +
                                                " count=" + std::to_string(countOffset) +
                                                " status=incomplete reason=count-decreased-during-probe");
                                        }
                                        continue;
                                    }
                                    if (countAfterProbe > maxElements)
                                    {
                                        if (chunkEvidence < kMaxDiscoveryEvidence)
                                        {
                                            ++chunkEvidence;
                                            result.Evidence.push_back(
                                                "chunked candidate objects=" + std::to_string(pointerOffset) +
                                                " count=" + std::to_string(countOffset) +
                                                " max_elements=" + std::to_string(maxElements) +
                                                " status=rejected reason=count-exceeds-capacity");
                                        }
                                        continue;
                                    }
                                    if (highest >= countAfterProbe)
                                    {
                                        if (chunkEvidence < kMaxDiscoveryEvidence)
                                        {
                                            ++chunkEvidence;
                                            result.Evidence.push_back(
                                                "chunked candidate objects=" + std::to_string(pointerOffset) +
                                                " count=" + std::to_string(countOffset) +
                                                " max_elements=" + std::to_string(maxElementsOffset) +
                                                " max_chunks=" + std::to_string(maxChunksOffset) +
                                                " num_chunks=" + std::to_string(numChunksOffset) +
                                                " status=rejected reason=count-boundary-contradicted count=" +
                                                std::to_string(countAfterProbe) +
                                                " resolved_index=" + std::to_string(highest));
                                        }
                                        break;
                                    }
                                }

                                ObjectContainerLayout layout;
                                layout.kind = ObjectContainerKind::Chunked;
                                layout.objectsOffset = pointerOffset;
                                layout.numElementsOffset = countOffset;
                                layout.maxElementsOffset = maxElementsOffset;
                                layout.maxChunksOffset = maxChunksOffset;
                                layout.numChunksOffset = numChunksOffset;
                                layout.elementsPerChunk = elementsPerChunk;
                                layout.itemObjectOffset = chunkShape.objectOffset;
                                layout.itemStride = chunkShape.stride;
                                layout.itemIndexOffset = chunkShape.indexOffset;
                                layout.packedPointers = packed != 0;
                                AddUniqueObjectCandidate(result.Layouts, std::move(layout),
                                                         0.35 + 0.65 * chunkShape.confidence, maxCandidates,
                                                         result.candidateOverflow);
                                if (chunkEvidence < kMaxDiscoveryEvidence)
                                {
                                    ++chunkEvidence;
                                    result.Evidence.push_back(
                                        "chunked candidate objects=" + std::to_string(pointerOffset) +
                                        " count=" + std::to_string(countOffset) +
                                        " max_elements=" + std::to_string(maxElementsOffset) +
                                        " max_chunks=" + std::to_string(maxChunksOffset) +
                                        " num_chunks=" + std::to_string(numChunksOffset) +
                                        " chunk_prefix=" + std::to_string(facts.prefix) +
                                        " elements_per_chunk=" + std::to_string(elementsPerChunk) +
                                        " item_stride=" + std::to_string(chunkShape.stride) +
                                        " status=accepted");
                                }
                            }
                        }
                    }
                }
            }
        }
        return result;
    }

    StandardObjectLayoutResult ObjectLayoutDiscovery::DiscoverStandard(uintptr_t root,
                                                                       RootTarget target,
                                                                       const DecodePlan &decode,
                                                                       int32_t maxCandidates) const
    {
        StandardObjectLayoutResult result;
        if (root == 0 || maxCandidates <= 0)
            return result;

        std::vector<int32_t> chunkOffsets;
        switch (target)
        {
        case RootTarget::ObjObjects:
            chunkOffsets = {0};
            break;
        case RootTarget::GUObjectArray:
            chunkOffsets = {16, 24, 0, 32};
            break;
        case RootTarget::Unknown:
            chunkOffsets = {0, 16, 24};
            break;
        case RootTarget::NamePool:
            return result;
        }

        constexpr int32_t kElementsPerChunk = 64 * 1024;
        struct FieldLayout
        {
            int32_t maxElements;
            int32_t count;
            int32_t maxChunks;
            int32_t numChunks;
            const char *name;
        };
        constexpr std::array<FieldLayout, 3> kFieldLayouts = {{
            {16, 20, 24, 28, "stock"},
            {24, 28, 32, 36, "plus8"},
            {32, 36, 40, 44, "plus16"},
        }};
        constexpr std::array<int32_t, 16> kSamples = {0, 1, 2, 4, 8, 16, 32, 64,
                                                      128, 256, 512, 1024, 2048, 4096, 8192, 16384};

        struct Shape
        {
            int32_t stride = 0;
            int32_t indexOffset = 0;
            int32_t tested = 0;
            int32_t empty = 0;
            int32_t valid = 0;
            double confidence = 0.0;
        };

        for (const int32_t chunkOffset : chunkOffsets)
        {
            const auto chunkArray = Add(root, static_cast<uintptr_t>(chunkOffset));
            if (!chunkArray)
                continue;
            const std::string rootPrefix = "root=" + Hex(root) + " target=" + RootTargetName(target) +
                                           " chunk_offset=" + std::to_string(chunkOffset);
            uintptr_t rawObjects = 0;
            if (!ReadPointer(*chunkArray, rawObjects))
            {
                result.Evidence.push_back(rootPrefix + " status=rejected reason=objects-field-unreadable raw=" +
                                          DescribeRawFields(memory_, *chunkArray));
                continue;
            }
            const uintptr_t objects = decode.objectStorage(rawObjects, *chunkArray);
            if (!IsReadablePointer(memory_, objects))
            {
                result.Evidence.push_back(rootPrefix + " objects=" + Hex(objects) +
                                          " status=rejected reason=chunk-table-unreadable raw=" +
                                          DescribeRawFields(memory_, *chunkArray));
                continue;
            }

            for (const FieldLayout &fieldLayout : kFieldLayouts)
            {
                const auto maxAddress = Add(*chunkArray, static_cast<uintptr_t>(fieldLayout.maxElements));
                const auto countAddress = Add(*chunkArray, static_cast<uintptr_t>(fieldLayout.count));
                const auto maxChunksAddress = Add(*chunkArray, static_cast<uintptr_t>(fieldLayout.maxChunks));
                const auto numChunksAddress = Add(*chunkArray, static_cast<uintptr_t>(fieldLayout.numChunks));
                int32_t rawMax = 0;
                int32_t rawCount = 0;
                int32_t rawMaxChunks = 0;
                int32_t rawNumChunks = 0;
                if (!maxAddress || !countAddress || !maxChunksAddress || !numChunksAddress ||
                    !ReadInt32(memory_, *maxAddress, rawMax) || !ReadInt32(memory_, *countAddress, rawCount) ||
                    !ReadInt32(memory_, *maxChunksAddress, rawMaxChunks) ||
                    !ReadInt32(memory_, *numChunksAddress, rawNumChunks))
                {
                    result.Evidence.push_back(rootPrefix + " field_layout=" + fieldLayout.name +
                                              " status=rejected reason=field-unreadable raw=" +
                                              DescribeRawFields(memory_, *chunkArray));
                    continue;
                }
                const int32_t maxElements = decode.objectCount(rawMax, *maxAddress);
                const int32_t count = decode.objectCount(rawCount, *countAddress);
                const int32_t maxChunks = decode.objectCount(rawMaxChunks, *maxChunksAddress);
                const int32_t numChunks = decode.objectCount(rawNumChunks, *numChunksAddress);

                std::string prefix = "root=" + Hex(root) + " target=" + RootTargetName(target) +
                                     " chunk_offset=" + std::to_string(chunkOffset) +
                                     " field_layout=" + fieldLayout.name +
                                     " objects=" + Hex(objects) +
                                     " count=" + std::to_string(count) +
                                     " max_elements=" + std::to_string(maxElements) +
                                     " max_chunks=" + std::to_string(maxChunks) +
                                     " num_chunks=" + std::to_string(numChunks);
                if (count < 64 || count > 0x08000000 || maxElements < count || maxElements > 0x08000000 ||
                    maxChunks <= 0 || numChunks <= 0 || numChunks > maxChunks)
                {
                    result.Evidence.push_back(prefix + " status=rejected reason=field-relations");
                    continue;
                }

                std::vector<int32_t> elementsPerChunkValues = {kElementsPerChunk};
                if (maxElements % maxChunks == 0)
                {
                    const int32_t derived = maxElements / maxChunks;
                    if (derived != kElementsPerChunk && derived > 0)
                        elementsPerChunkValues.push_back(derived);
                }

                for (const int32_t elementsPerChunk : elementsPerChunkValues)
                {
                    if (elementsPerChunk <= 0 || maxElements % elementsPerChunk != 0 ||
                        maxElements / elementsPerChunk != maxChunks ||
                        static_cast<int64_t>(numChunks) * elementsPerChunk < count)
                        continue;

                    std::vector<Shape> shapes;
                    for (const int32_t stride : {24, 16, 32})
                    {
                        for (const int32_t indexOffset : {12, 36})
                        {
                            Shape shape;
                            shape.stride = stride;
                            shape.indexOffset = indexOffset;
                            const auto validateIndex = [&](int32_t index)
                            {
                                if (index < 0 || index >= count)
                                    return;
                                ++shape.tested;
                                const int32_t chunkIndex = index / elementsPerChunk;
                                const int32_t withinChunk = index % elementsPerChunk;
                                if (chunkIndex >= numChunks)
                                    return;
                                const auto chunkSlot = Scaled(objects, chunkIndex, static_cast<int32_t>(sizeof(uintptr_t)));
                                if (!chunkSlot)
                                    return;
                                uintptr_t rawChunk = 0;
                                if (!ReadPointer(*chunkSlot, rawChunk))
                                    return;
                                const uintptr_t chunk = decode.objectChunk(rawChunk, *chunkSlot);
                                if (chunk == 0 || !memory_.IsReadable(chunk, sizeof(uintptr_t)))
                                    return;
                                const auto itemAddress = Scaled(chunk, withinChunk, stride);
                                if (!itemAddress)
                                    return;
                                uintptr_t rawObject = 0;
                                if (!ReadPointer(*itemAddress, rawObject))
                                    return;
                                const uintptr_t object = decode.objectPointer(rawObject, *itemAddress);
                                if (object == 0)
                                {
                                    ++shape.empty;
                                    return;
                                }
                                if (!IsLikelyObject(memory_, object))
                                    return;
                                const auto indexAddress = Add(object, static_cast<uintptr_t>(indexOffset));
                                int32_t reportedIndex = 0;
                                if (!indexAddress || !ReadInt32(memory_, *indexAddress, reportedIndex) ||
                                    decode.objectIndex(reportedIndex, *indexAddress) != index)
                                    return;

                                const auto classAddress = Add(object, 16);
                                const auto nameAddress = Add(object, 24);
                                const auto displayAddress = Add(object, 28);
                                const auto numberAddress = Add(object, 32);
                                uintptr_t classPointer = 0;
                                int32_t comparisonIndex = 0;
                                int32_t displayIndex = 0;
                                int32_t number = 0;
                                if (!classAddress || !nameAddress || !displayAddress || !numberAddress ||
                                    !ReadPointer(*classAddress, classPointer) ||
                                    !ReadInt32(memory_, *nameAddress, comparisonIndex) ||
                                    !ReadInt32(memory_, *displayAddress, displayIndex) ||
                                    !ReadInt32(memory_, *numberAddress, number))
                                    return;
                                if (classPointer == 0 || !IsLikelyObject(memory_, classPointer))
                                    return;
                                if (comparisonIndex == 0 && displayIndex == 0)
                                    return;
                                const auto classDisplay = Add(classPointer, 28);
                                int32_t classDisplayIndex = 0;
                                if (!classDisplay || !ReadInt32(memory_, *classDisplay, classDisplayIndex))
                                    return;

                                const auto outer32 = Add(object, 32);
                                const auto outer36 = Add(object, 36);
                                bool outerValid = false;
                                for (const auto &outerAddress : {outer36, outer32})
                                {
                                    if (!outerAddress)
                                        continue;
                                    uintptr_t outer = 0;
                                    if (ReadPointer(*outerAddress, outer) && (outer == 0 || IsLikelyObject(memory_, outer)))
                                    {
                                        outerValid = true;
                                        break;
                                    }
                                }
                                if (!outerValid)
                                    return;
                                ++shape.valid;
                            };

                            for (const int32_t index : kSamples)
                                validateIndex(index);
                            const std::array<int32_t, 6> tailSamples = {
                                count - 1, count / 2, std::min(count - 1, elementsPerChunk - 1),
                                std::min(count - 1, elementsPerChunk), std::min(count - 1, 2 * elementsPerChunk - 1),
                                std::min(count - 1, 2 * elementsPerChunk)};
                            for (const int32_t index : tailSamples)
                                validateIndex(index);

                            const int32_t nonEmpty = shape.tested - shape.empty;
                            shape.confidence = nonEmpty > 0 ? static_cast<double>(shape.valid) / nonEmpty : 0.0;
                            if (shape.valid >= 5 && nonEmpty >= 5 && shape.confidence >= 0.80)
                                shapes.push_back(shape);
                        }
                    }

                    prefix += " elements_per_chunk=" + std::to_string(elementsPerChunk);
                    if (shapes.empty())
                    {
                        result.Evidence.push_back(prefix + " status=rejected reason=no-consistent-item-shape");
                        continue;
                    }
                    std::sort(shapes.begin(), shapes.end(), [](const Shape &left, const Shape &right)
                              {
                                  if ((left.indexOffset == 12) != (right.indexOffset == 12))
                                      return left.indexOffset == 12;
                                  if (left.valid != right.valid)
                                      return left.valid > right.valid;
                                  return left.confidence > right.confidence; });
                    const Shape &best = shapes.front();
                    ObjectContainerLayout layout;
                    layout.kind = ObjectContainerKind::Chunked;
                    layout.objectsOffset = chunkOffset;
                    layout.maxElementsOffset = chunkOffset + fieldLayout.maxElements;
                    layout.numElementsOffset = chunkOffset + fieldLayout.count;
                    layout.maxChunksOffset = chunkOffset + fieldLayout.maxChunks;
                    layout.numChunksOffset = chunkOffset + fieldLayout.numChunks;
                    layout.elementsPerChunk = elementsPerChunk;
                    layout.itemObjectOffset = 0;
                    layout.itemStride = best.stride;
                    layout.itemIndexOffset = best.indexOffset;
                    layout.packedPointers = false;
                    layout.chunkFieldsValidated = true;
                    if (!layout.IsValid())
                    {
                        result.Evidence.push_back(prefix + " status=rejected reason=layout-invalid");
                        continue;
                    }
                    AddUniqueObjectCandidate(result.Layouts, layout, 0.90 + 0.10 * best.confidence, maxCandidates,
                                             result.candidateOverflow);
                    result.Evidence.push_back(prefix + " item_stride=" + std::to_string(best.stride) +
                                              " item_index=" + std::to_string(best.indexOffset) +
                                              " valid=" + std::to_string(best.valid) +
                                              " tested=" + std::to_string(best.tested) +
                                              " empty=" + std::to_string(best.empty) +
                                              " confidence=" + std::to_string(best.confidence) +
                                              " status=accepted");
                }
            }
        }
        return result;
    }

    bool NameLayoutDiscovery::ReadPointer(uintptr_t address, uintptr_t &value) const
    {
        return memory_.Read(address, value);
    }

    bool NameLayoutDiscovery::ReadPoolEntry(uintptr_t entry,
                                            const NamePoolLayout &layout,
                                            const DecodePlan &decode,
                                            std::string &name) const
    {
        uint16_t header = 0;
        const auto headerAddress = Add(entry, static_cast<uintptr_t>(layout.entryHeaderOffset));
        if (!headerAddress || !memory_.Read(*headerAddress, header))
            return false;
        header = decode.nameHeader(header, *headerAddress);
        const int32_t length = static_cast<int32_t>(header >> layout.entryLengthShift);
        if (length != 4 || (header & layout.entryWideMask) != 0)
            return false;
        std::array<uint8_t, 4> text{};
        const auto stringAddress = Add(entry, static_cast<uintptr_t>(layout.entryStringOffset));
        if (!stringAddress || !memory_.ReadBytes(*stringAddress, text.data(), text.size()).Ok() ||
            !decode.nameText(text, *stringAddress, false))
            return false;
        name.assign(reinterpret_cast<const char *>(text.data()), text.size());
        return true;
    }

    std::vector<std::pair<NameContainerLayout, double>> NameLayoutDiscovery::Discover(
        uintptr_t root, const DecodePlan &decode, int32_t maxCandidates) const
    {
        bool searchIncomplete = false;
        auto layouts = Discover(root, decode, maxCandidates, searchIncomplete);
        if (searchIncomplete)
            layouts.clear();
        return layouts;
    }

    std::vector<std::pair<NameContainerLayout, double>> NameLayoutDiscovery::Discover(
        uintptr_t root, const DecodePlan &decode, int32_t maxCandidates, bool &searchIncomplete) const
    {
        std::vector<std::pair<NameContainerLayout, double>> result;
        searchIncomplete = false;
        if (root == 0 || maxCandidates <= 0 || !memory_.IsReadable(root, 0x100))
            return result;
        const auto appendCandidate = [&](NameContainerLayout layout, double score)
        {
            if (std::any_of(result.begin(), result.end(), [&](const auto &candidate)
                            { return candidate.first.kind == layout.kind &&
                                     (layout.kind == NameContainerKind::Pool ? candidate.first.pool.blocksOffset == layout.pool.blocksOffset &&
                                                                                   candidate.first.pool.blocksBit == layout.pool.blocksBit &&
                                                                                   candidate.first.pool.entryStride == layout.pool.entryStride &&
                                                                                   candidate.first.pool.entryHeaderOffset == layout.pool.entryHeaderOffset &&
                                                                                   candidate.first.pool.entryStringOffset == layout.pool.entryStringOffset &&
                                                                                   candidate.first.pool.entryLengthShift == layout.pool.entryLengthShift &&
                                                                                   candidate.first.pool.entryWideMask == layout.pool.entryWideMask &&
                                                                                   candidate.first.pool.currentBlockFromBlocks == layout.pool.currentBlockFromBlocks &&
                                                                                   candidate.first.pool.byteCursorFromBlocks == layout.pool.byteCursorFromBlocks
                                                                             : candidate.first.array.chunksOffset == layout.array.chunksOffset &&
                                                                                   candidate.first.array.elementsPerChunk == layout.array.elementsPerChunk &&
                                                                                   candidate.first.array.entryIndexOffset == layout.array.entryIndexOffset &&
                                                                                   candidate.first.array.entryStringOffset == layout.array.entryStringOffset); }))
                return true;
            if (static_cast<int32_t>(result.size()) >= maxCandidates)
            {
                searchIncomplete = true;
                return false;
            }
            result.emplace_back(std::move(layout), score);
            return true;
        };

        for (int32_t pointerOffset = 0; pointerOffset <= 0x100 - static_cast<int32_t>(sizeof(uintptr_t)); pointerOffset += 4)
        {
            uintptr_t raw = 0;
            if (!ReadPointer(root + static_cast<uintptr_t>(pointerOffset), raw))
                continue;

            const uintptr_t target = decode.nameBlocks(raw, root + static_cast<uintptr_t>(pointerOffset));
            if (!IsReadablePointer(memory_, target))
                continue;

            for (int32_t stringOffset : {2, 4, 6, 8})
            {
                for (int32_t headerOffset : {0, 2, 4})
                {
                    if (headerOffset + 2 > stringOffset)
                        continue;
                    for (int32_t shift = 0; shift < 16; ++shift)
                    {
                        if ((static_cast<uint16_t>(4) << shift) == 0)
                            continue;
                        for (int32_t stride : {2, 4})
                        {
                            for (int32_t blocksBit = 1; blocksBit <= 24; ++blocksBit)
                            {
                                NamePoolLayout pool;
                                pool.blocksOffset = pointerOffset;
                                pool.blocksBit = blocksBit;
                                pool.entryStride = stride;
                                pool.entryHeaderOffset = headerOffset;
                                pool.entryStringOffset = stringOffset;
                                pool.entryLengthShift = shift;
                                pool.entryWideMask = 1;
                                const uintptr_t table = root + static_cast<uintptr_t>(pointerOffset);
                                if (table >= 8 && memory_.IsReadable(table - 8, 8))
                                {
                                    uint32_t block = 0;
                                    uint32_t cursor = 0;
                                    const uint32_t entriesPerBlock = uint32_t{1} << pool.blocksBit;
                                    if (entriesPerBlock > std::numeric_limits<size_t>::max() / static_cast<size_t>(stride))
                                        continue;
                                    const size_t blockSize = static_cast<size_t>(entriesPerBlock) * static_cast<size_t>(stride);
                                    const uint64_t blockIndexLimit = uint64_t{1} << (31 - pool.blocksBit);
                                    if (memory_.ReadFreshBytes(table - 8, &block, sizeof(block)).Ok() &&
                                        memory_.ReadFreshBytes(table - 4, &cursor, sizeof(cursor)).Ok() &&
                                        static_cast<uint64_t>(block) < blockIndexLimit && cursor <= blockSize &&
                                        cursor % static_cast<uint32_t>(stride) == 0)
                                    {
                                        pool.currentBlockFromBlocks = -8;
                                        pool.byteCursorFromBlocks = -4;
                                    }
                                }
                                std::string name;
                                if (!ReadPoolEntry(target, pool, decode, name) || name != "None")
                                    continue;
                                NameContainerLayout layout;
                                layout.kind = NameContainerKind::Pool;
                                layout.pool = pool;
                                const LayoutProbeReport prefix = NameLayoutProbe(memory_).Validate(root, layout, decode);
                                searchIncomplete = searchIncomplete || prefix.incomplete;
                                if (!prefix.accepted)
                                    continue;
                                if (!appendCandidate(std::move(layout), 0.90))
                                    return result;
                            }
                        }
                    }
                }
            }
        }

        if (decode.nameText.RequiresLength())
            return result;

        for (int32_t chunksOffset = 0; chunksOffset <= 0x100 - static_cast<int32_t>(sizeof(uintptr_t)); chunksOffset += 4)
        {
            const uintptr_t chunksAddress = root + static_cast<uintptr_t>(chunksOffset);
            uintptr_t rawChunk = 0;
            if (!ReadPointer(chunksAddress, rawChunk))
                continue;
            const uintptr_t chunk = decode.nameChunks(rawChunk, chunksAddress);
            if (!IsReadablePointer(memory_, chunk))
                continue;
            uintptr_t rawEntry = 0;
            if (!ReadPointer(chunk, rawEntry))
                continue;
            const uintptr_t entry = decode.nameEntry(rawEntry, chunk);
            if (!IsReadablePointer(memory_, entry))
                continue;

            std::vector<int32_t> stringOffsets;
            for (int32_t offset = 0; offset <= 0x80; offset += 2)
            {
                std::array<uint8_t, 5> text{};
                const auto stringAddress = Add(entry, static_cast<uintptr_t>(offset));
                if (stringAddress && memory_.ReadBytes(*stringAddress, text.data(), text.size()).Ok() &&
                    text[4] == 0)
                {
                    std::array<uint8_t, 4> name{};
                    std::copy_n(text.begin(), name.size(), name.begin());
                    if (decode.nameText(name, *stringAddress, false) &&
                        std::memcmp(name.data(), "None", name.size()) == 0)
                        stringOffsets.push_back(offset);
                }
            }
            if (stringOffsets.empty())
                continue;

            for (const int32_t stringOffset : stringOffsets)
            {
                std::vector<int32_t> indexOffsets;
                for (int32_t offset = 0; offset + static_cast<int32_t>(sizeof(uint32_t)) <= stringOffset;
                     offset += static_cast<int32_t>(sizeof(uint32_t)))
                {
                    int32_t indexValue = 0;
                    const auto indexAddress = Add(entry, static_cast<uintptr_t>(offset));
                    if (indexAddress && memory_.Read(*indexAddress, indexValue) &&
                        (decode.nameEntryIndex(static_cast<uint32_t>(indexValue), *indexAddress) >> 1) == 0)
                        indexOffsets.push_back(offset);
                }
                for (const int32_t indexOffset : indexOffsets)
                {
                    const auto shifts = InferNameArrayChunkShifts(memory_, chunksAddress,
                                                                  static_cast<int32_t>(sizeof(uintptr_t)),
                                                                  indexOffset, decode);
                    for (const int32_t shift : shifts)
                    {
                        NameArrayLayout array;
                        array.chunksOffset = chunksOffset;
                        array.elementsPerChunk = 1 << shift;
                        array.entryIndexOffset = indexOffset;
                        array.entryStringOffset = stringOffset;
                        NameContainerLayout layout;
                        layout.kind = NameContainerKind::Array;
                        layout.array = array;
                        if (!appendCandidate(std::move(layout), 0.80))
                            return result;
                    }
                }
            }
        }
        return result;
    }
} // namespace nextdumper::binding
