#include "nextdumper/binding/LayoutProbes.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <string_view>

#include "nextdumper/common/Hex.hpp"
#include "nextdumper/common/UeHardcodedNames.hpp"

namespace nextdumper::binding
{
    namespace
    {
        using ::nextdumper::common::Hex;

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

        bool ReadPointer(const IMemorySource &memory, uintptr_t address, uintptr_t &value)
        {
            return memory.Read(address, value);
        }
    } // namespace

    bool ObjectLayoutProbe::IsLikelyObject(uintptr_t address) const
    {
        if (address == 0 || !memory_.IsReadable(address, sizeof(uintptr_t)))
            return false;

        uintptr_t vtable = 0;
        if (!memory_.Read(address, vtable) || vtable == 0)
            return false;
        if (!memory_.IsReadable(vtable, sizeof(uintptr_t)))
            return false;

        uintptr_t firstFunction = 0;
        if (!memory_.Read(vtable, firstFunction) || firstFunction == 0)
            return false;
        return memory_.IsExecutable(firstFunction, sizeof(uintptr_t));
    }

    LayoutProbeReport ObjectLayoutProbe::Validate(uintptr_t root,
                                                  const ObjectContainerLayout &layout,
                                                  const DecodePlan &decode,
                                                  int32_t maxSamples) const
    {
        LayoutProbeReport report;
        const uint64_t generation = memory_.AddressSpaceGeneration();
        const uint64_t readFailuresBefore = memory_.Stats().failures;
        const bool fixed = layout.kind == ObjectContainerKind::Fixed;
        if (root == 0 || !layout.IsValid() || maxSamples <= 0)
        {
            report.failures.push_back("invalid object layout probe input");
            return report;
        }

        if (layout.kind == ObjectContainerKind::Chunked && !layout.chunkFieldsValidated)
        {
            // FChunkedFixedUObjectArray 的声明顺序在 4.23 到 5.6 全部版本中一致
            // Objects、PreAllocatedObjects、MaxElements、NumElements、MaxChunks、NumChunks
            // 检查该关系可以避免仅因为数值碰巧等于抽样索引，就把 FUObjectArray 的 ObjFirstGCIndex 等 bookkeeping 字段接受为 NumElements
            // 该检查只约束按声明顺序给」的候选，字段位置由数据不变量判定的候选置 chunkFieldsValidated 后走数值校验
            const int64_t expectedMaxElements = static_cast<int64_t>(layout.objectsOffset) + sizeof(uintptr_t) * 2;
            const int64_t expectedNumElements = expectedMaxElements + sizeof(int32_t);
            const int64_t expectedMaxChunks = expectedNumElements + sizeof(int32_t);
            const int64_t expectedNumChunks = expectedMaxChunks + sizeof(int32_t);
            if (layout.maxElementsOffset != expectedMaxElements ||
                layout.numElementsOffset != expectedNumElements ||
                layout.maxChunksOffset != expectedMaxChunks ||
                layout.numChunksOffset != expectedNumChunks)
            {
                report.failures.push_back("chunked UObject array field ordering is inconsistent with the engine declaration order");
                return report;
            }
        }

        const auto countAddress = Add(root, static_cast<uintptr_t>(layout.numElementsOffset));
        const auto storageAddress = Add(root, static_cast<uintptr_t>(layout.objectsOffset));
        if (!countAddress || !storageAddress)
        {
            report.failures.push_back("object header address overflow");
            return report;
        }

        uintptr_t rawStorage = 0;
        if (!memory_.ReadFreshBytes(*storageAddress, &rawStorage, sizeof(rawStorage)).Ok())
        {
            report.incomplete = true;
            report.failures.push_back("object storage is unreadable");
            return report;
        }
        const uintptr_t storage = decode.objectStorage(rawStorage, *storageAddress);
        if (storage == 0)
        {
            report.failures.push_back("object storage is null");
            return report;
        }

        int32_t rawCount = 0;
        if (!memory_.ReadFreshBytes(*countAddress, &rawCount, sizeof(rawCount)).Ok())
        {
            report.incomplete = true;
            report.failures.push_back("object count is unreadable");
            return report;
        }
        const int32_t count = decode.objectCount(rawCount, *countAddress);
        if (count <= 0 || count > 0x08000000)
        {
            report.failures.push_back("object count is outside the supported range");
            return report;
        }

        std::optional<uintptr_t> capacityAddress;
        int32_t capacity = -1;
        if (layout.maxElementsOffset >= 0)
        {
            capacityAddress = Add(root, static_cast<uintptr_t>(layout.maxElementsOffset));
            int32_t rawCapacity = 0;
            if (!capacityAddress || !memory_.ReadFreshBytes(*capacityAddress, &rawCapacity, sizeof(rawCapacity)).Ok())
            {
                report.incomplete = true;
                report.failures.push_back("object capacity is unreadable");
                return report;
            }
            capacity = decode.objectCount(rawCapacity, *capacityAddress);
            if (capacity < count || capacity > 0x08000000)
            {
                report.failures.push_back("object capacity is outside the supported range");
                return report;
            }
        }

        const auto readChunks = [&](int32_t offset, std::optional<int32_t> &value)
        {
            if (offset < 0)
                return true;
            const auto address = Add(root, static_cast<uintptr_t>(offset));
            int32_t observed = 0;
            if (!address || !memory_.ReadFreshBytes(*address, &observed, sizeof(observed)).Ok())
                return false;
            value = decode.objectCount(observed, *address);
            return true;
        };
        std::optional<int32_t> numChunks;
        std::optional<int32_t> maxChunks;
        if (!fixed)
        {
            if (!readChunks(layout.numChunksOffset, numChunks) || !readChunks(layout.maxChunksOffset, maxChunks))
            {
                report.incomplete = true;
                report.failures.push_back("object chunk counts are unreadable");
                return report;
            }
            const int32_t requiredChunks = (count - 1) / layout.elementsPerChunk + 1;
            if (!numChunks || !maxChunks || *numChunks < requiredChunks || *numChunks > *maxChunks ||
                *maxChunks <= 0 || static_cast<int64_t>(*numChunks) * layout.elementsPerChunk < count ||
                static_cast<int64_t>(*maxChunks) * layout.elementsPerChunk != capacity)
            {
                report.failures.push_back("object chunk capacity relationships are inconsistent");
                return report;
            }
        }

        constexpr std::array<int32_t, 16> samples = {0, 1, 2, 4, 8, 16, 32, 64,
                                                     128, 256, 512, 1024, 2048, 4096, 8192, 16384};
        const int32_t stride = std::max(1, count / std::max(1, maxSamples));

        std::map<uintptr_t, uintptr_t> sampledChunks;
        auto validateIndex = [&](int32_t index)
        {
            if (index < 0 || index >= count)
                return;
            ++report.tested;

            uintptr_t item = 0;
            if (layout.kind == ObjectContainerKind::Fixed)
            {
                const auto address = Scaled(storage, index, layout.itemStride);
                if (!address)
                    return;
                item = *address;
            }
            else
            {
                const int32_t chunkIndex = index / layout.elementsPerChunk;
                const int32_t within = index % layout.elementsPerChunk;
                const auto slot = Scaled(storage, chunkIndex, static_cast<int32_t>(sizeof(uintptr_t)));
                uintptr_t rawChunk = 0;
                if (!slot || !memory_.ReadFreshBytes(*slot, &rawChunk, sizeof(rawChunk)).Ok())
                {
                    report.incomplete = true;
                    return;
                }
                const uintptr_t chunk = decode.objectChunk(rawChunk, *slot);
                const auto [at, inserted] = sampledChunks.emplace(*slot, chunk);
                if ((!inserted && at->second != chunk) || chunk == 0 || !memory_.IsReadable(chunk, sizeof(uintptr_t)))
                {
                    report.incomplete = true;
                    return;
                }
                const auto address = Scaled(chunk, within, layout.itemStride);
                if (!address)
                {
                    report.incomplete = true;
                    return;
                }
                item = *address;
            }

            uintptr_t rawObject = 0;
            const auto objectSlot = Add(item, static_cast<uintptr_t>(layout.itemObjectOffset));
            if (!objectSlot || !ReadPointer(memory_, *objectSlot, rawObject))
            {
                report.incomplete = true;
                return;
            }
            const uintptr_t object = decode.objectPointer(UnpackObjectItemPointer(rawObject, layout.packedPointers), *objectSlot);

            // 允许存在空槽，这不违背容器的布局规则
            if (object == 0)
            {
                ++report.empty;
                return;
            }
            if (!IsLikelyObject(object))
                return;

            const auto indexAddress = Add(object, static_cast<uintptr_t>(layout.itemIndexOffset));
            if (!indexAddress)
                return;
            int32_t reportedIndex = 0;
            if (!memory_.Read(*indexAddress, reportedIndex))
            {
                report.incomplete = true;
                return;
            }
            reportedIndex = decode.objectIndex(reportedIndex, *indexAddress);
            if (reportedIndex == index)
                ++report.valid;
        };

        for (int32_t index : samples)
            validateIndex(index);
        for (int32_t index = 0; index < count && report.tested < maxSamples; index += stride)
            validateIndex(index);

        {
            int32_t finalRawCount = 0;
            if (!memory_.ReadFreshBytes(*countAddress, &finalRawCount, sizeof(finalRawCount)).Ok() ||
                decode.objectCount(finalRawCount, *countAddress) != count)
            {
                report.incomplete = true;
                report.failures.push_back("object count changed during object-array probe");
                return report;
            }
        }
        if (capacityAddress)
        {
            int32_t finalRawCapacity = 0;
            if (!memory_.ReadFreshBytes(*capacityAddress, &finalRawCapacity, sizeof(finalRawCapacity)).Ok() ||
                decode.objectCount(finalRawCapacity, *capacityAddress) != capacity)
            {
                report.incomplete = true;
                report.failures.push_back("object capacity changed during object-array probe");
                return report;
            }
        }
        {
            uintptr_t finalRawStorage = 0;
            if (memory_.AddressSpaceGeneration() != generation ||
                !memory_.ReadFreshBytes(*storageAddress, &finalRawStorage, sizeof(finalRawStorage)).Ok() ||
                decode.objectStorage(finalRawStorage, *storageAddress) != storage)
            {
                report.incomplete = true;
                report.failures.push_back("object storage changed during object-array probe");
                return report;
            }
        }

        if (!fixed)
        {
            std::optional<int32_t> finalNumChunks;
            std::optional<int32_t> finalMaxChunks;
            if (!readChunks(layout.numChunksOffset, finalNumChunks) ||
                !readChunks(layout.maxChunksOffset, finalMaxChunks) ||
                finalNumChunks != numChunks || finalMaxChunks != maxChunks)
            {
                report.incomplete = true;
                report.failures.push_back("object chunk counts changed during object-array probe");
                return report;
            }
            for (const auto &[slot, expected] : sampledChunks)
            {
                uintptr_t rawChunk = 0;
                if (!memory_.ReadFreshBytes(slot, &rawChunk, sizeof(rawChunk)).Ok() ||
                    decode.objectChunk(rawChunk, slot) != expected)
                {
                    report.incomplete = true;
                    report.failures.push_back("object chunk pointer changed during object-array probe");
                    return report;
                }
            }
        }
        if (report.incomplete || memory_.Stats().failures != readFailuresBefore ||
            memory_.AddressSpaceGeneration() != generation)
        {
            report.incomplete = true;
            report.failures.push_back("object-array probe has incomplete read evidence");
            return report;
        }
        const int32_t nonEmpty = report.tested - report.empty;
        report.confidence = nonEmpty > 0 ? static_cast<double>(report.valid) / nonEmpty : 0.0;
        report.accepted = report.valid >= 5 && report.confidence >= 0.80;
        report.evidence.push_back("empty object slots were treated as holes, not layout failures");
        report.evidence.push_back("validated non-empty slots through UObject internal index");
        report.evidence.push_back("object probe empty=" + std::to_string(report.empty) +
                                  " failed=" + std::to_string(nonEmpty - report.valid));
        if (!report.accepted)
            report.failures.push_back("insufficient self-consistent UObject samples");
        return report;
    }

    bool NameLayoutProbe::ReadString(uintptr_t address, int32_t length, bool wide,
                                     const DecodePlan &decode, std::string &out) const
    {
        if (length <= 0 || length > 1024)
            return false;
        const size_t characterWidth = wide ? sizeof(char16_t) : sizeof(char);
        const size_t characterCount = static_cast<size_t>(length);
        if (characterCount > std::numeric_limits<size_t>::max() / characterWidth)
            return false;
        std::vector<uint8_t> bytes(characterCount * characterWidth);
        if (!memory_.ReadBytes(address, bytes.data(), bytes.size()).Ok() ||
            !decode.nameText(bytes, address, wide))
            return false;
        if (!wide)
        {
            out.assign(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            return true;
        }

        out.clear();
        for (size_t offset = 0; offset < bytes.size(); offset += sizeof(char16_t))
        {
            char16_t character = 0;
            std::memcpy(&character, bytes.data() + offset, sizeof(character));
            if (character == 0)
                break;
            if (character < 0x80)
                out.push_back(static_cast<char>(character));
            else
                out.push_back('?');
        }
        return true;
    }

    std::optional<std::string> NameLayoutProbe::ReadTerminatedString(uintptr_t address, bool wide,
                                                                     const DecodePlan &decode) const
    {
        constexpr size_t maxCharacters = 1024;
        constexpr size_t windowCharacters = 64;
        const size_t width = wide ? sizeof(char16_t) : sizeof(uint8_t);
        const uint64_t generation = memory_.AddressSpaceGeneration();
        if (address == 0)
            return std::nullopt;
        std::vector<uint8_t> raw;
        raw.reserve(maxCharacters * width);
        size_t charactersRead = 0;
        while (charactersRead < maxCharacters)
        {
            size_t characters = std::min(windowCharacters, maxCharacters - charactersRead);
            std::vector<uint8_t> window;
            while (characters != 0)
            {
                const auto windowAddress = Add(address, static_cast<uintptr_t>(charactersRead * width));
                if (!windowAddress)
                    return std::nullopt;
                const size_t byteCount = characters * width;
                if (!memory_.IsReadable(*windowAddress, byteCount))
                {
                    characters /= 2;
                    continue;
                }
                window.resize(byteCount);
                if (memory_.AddressSpaceGeneration() != generation ||
                    !memory_.ReadFreshBytes(*windowAddress, window.data(), window.size()).Ok())
                    return std::nullopt;
                break;
            }
            if (characters == 0)
                return std::nullopt;
            raw.insert(raw.end(), window.begin(), window.end());
            charactersRead += characters;
            size_t terminatedBytes = 0;
            if (!wide)
            {
                const auto end = std::find(raw.begin(), raw.end(), uint8_t{0});
                if (end != raw.end())
                    terminatedBytes = static_cast<size_t>(end - raw.begin()) + 1;
            }
            else
            {
                for (size_t offset = 0; offset + width <= raw.size(); offset += width)
                {
                    bool zero = true;
                    for (size_t byte = 0; byte < width; ++byte)
                        zero = zero && raw[offset + byte] == 0;
                    if (zero)
                    {
                        terminatedBytes = offset + width;
                        break;
                    }
                }
            }
            if (terminatedBytes == 0)
                continue;
            if (memory_.AddressSpaceGeneration() != generation)
                return std::nullopt;
            std::vector<uint8_t> stable(terminatedBytes);
            std::memcpy(stable.data(), raw.data(), stable.size());
            if (!memory_.ReadFreshBytes(address, stable.data(), stable.size()).Ok() ||
                !std::equal(stable.begin(), stable.end(), raw.begin()) ||
                memory_.AddressSpaceGeneration() != generation)
                return std::nullopt;
            const size_t textBytes = terminatedBytes - width;
            if (textBytes == 0)
                return std::nullopt;
            std::vector<uint8_t> decoded(textBytes);
            std::memcpy(decoded.data(), raw.data(), decoded.size());
            if (!decode.nameText(decoded, address, wide))
                return std::nullopt;
            if (!wide)
                return std::string(decoded.begin(), decoded.end());
            std::string text;
            text.reserve(decoded.size() / width);
            for (size_t offset = 0; offset + sizeof(char16_t) <= decoded.size(); offset += sizeof(char16_t))
            {
                char16_t character = 0;
                std::memcpy(&character, decoded.data() + offset, sizeof(character));
                if (character < 0x80)
                    text.push_back(static_cast<char>(character));
                else
                    text.push_back('?');
            }
            return text;
        }
        return std::nullopt;
    }

    bool NameLayoutProbe::ReadEntry(uintptr_t entry,
                                    const NameContainerLayout &layout,
                                    const DecodePlan &decode,
                                    std::string &out) const
    {
        if (entry == 0)
            return false;
        uint16_t rawHeader = 0;

        if (layout.kind == NameContainerKind::Array)
        {
            uint32_t rawIndex = 0;
            const auto indexAddress = Add(entry, static_cast<uintptr_t>(layout.array.entryIndexOffset));
            const auto stringAddress = Add(entry, static_cast<uintptr_t>(layout.array.entryStringOffset));
            if (!indexAddress || !stringAddress || !memory_.Read(*indexAddress, rawIndex))
                return false;
            const uint32_t index = decode.nameEntryIndex(rawIndex, *indexAddress);
            const auto text = ReadTerminatedString(*stringAddress, (index & 1u) != 0, decode);
            if (!text)
                return false;
            out = *text;
            return true;
        }

        const auto headerAddress = Add(entry, static_cast<uintptr_t>(layout.pool.entryHeaderOffset));
        const auto stringAddress = Add(entry, static_cast<uintptr_t>(layout.pool.entryStringOffset));
        if (!headerAddress || !stringAddress || !memory_.Read(*headerAddress, rawHeader))
            return false;
        const uint16_t header = decode.nameHeader(rawHeader, *headerAddress);
        const int32_t length = static_cast<int32_t>(header >> layout.pool.entryLengthShift);
        const bool wide = (header & layout.pool.entryWideMask) != 0;
        return ReadString(*stringAddress, length, wide, decode, out);
    }

    LayoutProbeReport NameLayoutProbe::Validate(uintptr_t root,
                                                const NameContainerLayout &layout,
                                                const DecodePlan &decode) const
    {
        return Validate(root, layout, decode, false);
    }

    LayoutProbeReport NameLayoutProbe::Validate(uintptr_t root,
                                                const NameContainerLayout &layout,
                                                const DecodePlan &decode,
                                                bool requireChunkWitness) const
    {
        LayoutProbeReport report;
        if (root == 0 || !layout.IsValid() || !decode.IsValid() ||
            (layout.kind == NameContainerKind::Array && decode.nameText.RequiresLength()))
        {
            report.failures.push_back("invalid name layout probe input");
            return report;
        }

        const uint64_t generation = memory_.AddressSpaceGeneration();
        std::map<uintptr_t, uintptr_t> arrayPointers;
        std::map<uintptr_t, uint32_t> arrayIndices;
        int32_t arrayWitnesses = 0;
        uintptr_t entry0 = 0;
        if (layout.kind == NameContainerKind::Array)
        {
            const auto chunks = Add(root, static_cast<uintptr_t>(layout.array.chunksOffset));
            uintptr_t rawChunk = 0;
            if (!chunks || !memory_.ReadFreshBytes(*chunks, &rawChunk, sizeof(rawChunk)).Ok())
            {
                report.incomplete = true;
                report.failures.push_back("name array chunk table is unreadable");
                return report;
            }
            arrayPointers.emplace(*chunks, rawChunk);
            const uintptr_t chunk = decode.nameChunks(rawChunk, *chunks);
            if (!memory_.ReadFreshBytes(chunk, &entry0, sizeof(entry0)).Ok())
            {
                report.incomplete = true;
                report.failures.push_back("name array entry zero is unreadable");
                return report;
            }
            arrayPointers.emplace(chunk, entry0);
            entry0 = decode.nameEntry(entry0, chunk);
        }
        else
        {
            const auto blocks = Add(root, static_cast<uintptr_t>(layout.pool.blocksOffset));
            uintptr_t rawBlock = 0;
            if (!blocks || !memory_.Read(*blocks, rawBlock))
            {
                report.failures.push_back("name pool block table is unreadable");
                return report;
            }
            const uintptr_t block = decode.nameBlocks(rawBlock, *blocks);
            entry0 = decode.nameEntry(block, block);
        }

        std::string none;
        if (layout.kind == NameContainerKind::Array)
        {
            const auto entryIndex = Add(entry0, static_cast<uintptr_t>(layout.array.entryIndexOffset));
            uint32_t rawIndex0 = 0;
            if (!entryIndex || !memory_.ReadFreshBytes(*entryIndex, &rawIndex0, sizeof(rawIndex0)).Ok())
            {
                report.incomplete = true;
                report.failures.push_back("name array entry zero index is unreadable");
                return report;
            }
            if ((decode.nameEntryIndex(rawIndex0, *entryIndex) >> 1) != 0)
            {
                report.failures.push_back("name array entry zero index is inconsistent");
                return report;
            }
            arrayIndices.emplace(*entryIndex, rawIndex0);
            if (!ReadEntry(entry0, layout, decode, none) || none != "None")
            {
                report.failures.push_back("name entry zero did not decode to None");
                return report;
            }

            const auto chunks = Add(root, static_cast<uintptr_t>(layout.array.chunksOffset));
            if (!chunks)
            {
                report.failures.push_back("name array chunk table address overflow");
                return report;
            }
            size_t witnesses = 0;
            bool foundLaterChunk = false;
            for (int32_t chunkIndex = 1; chunkIndex < 8 && !foundLaterChunk; ++chunkIndex)
            {
                const auto chunkSlot = Scaled(*chunks, chunkIndex, static_cast<int32_t>(sizeof(uintptr_t)));
                uintptr_t rawChunk = 0;
                if (!chunkSlot || !memory_.ReadFreshBytes(*chunkSlot, &rawChunk, sizeof(rawChunk)).Ok())
                {
                    report.incomplete = true;
                    report.failures.push_back("name array later chunk pointer is unreadable");
                    return report;
                }
                arrayPointers.emplace(*chunkSlot, rawChunk);
                const uintptr_t chunk = decode.nameChunks(rawChunk, *chunkSlot);
                if (chunk == 0)
                    break;
                if (!memory_.IsReadable(chunk, sizeof(uintptr_t)))
                {
                    report.failures.push_back("name array later chunk is invalid");
                    return report;
                }
                for (int32_t within = 0; within < std::min(16, layout.array.elementsPerChunk); ++within)
                {
                    const auto entrySlot = Scaled(chunk, within, static_cast<int32_t>(sizeof(uintptr_t)));
                    uintptr_t rawEntry = 0;
                    if (!entrySlot || !memory_.ReadFreshBytes(*entrySlot, &rawEntry, sizeof(rawEntry)).Ok())
                    {
                        report.incomplete = true;
                        report.failures.push_back("name array later entry slot is unreadable");
                        return report;
                    }
                    arrayPointers.emplace(*entrySlot, rawEntry);
                    const uintptr_t entry = decode.nameEntry(rawEntry, *entrySlot);
                    if (entry == 0)
                        continue;
                    const auto indexAddress = Add(entry, static_cast<uintptr_t>(layout.array.entryIndexOffset));
                    uint32_t rawIndex = 0;
                    if (!indexAddress || !memory_.ReadFreshBytes(*indexAddress, &rawIndex, sizeof(rawIndex)).Ok())
                    {
                        report.incomplete = true;
                        report.failures.push_back("name array later entry index is unreadable");
                        return report;
                    }
                    arrayIndices.emplace(*indexAddress, rawIndex);
                    const uint64_t expected = static_cast<uint64_t>(chunkIndex) *
                                                  static_cast<uint32_t>(layout.array.elementsPerChunk) +
                                              static_cast<uint32_t>(within);
                    if ((decode.nameEntryIndex(rawIndex, *indexAddress) >> 1) != expected)
                    {
                        report.failures.push_back("name array chunk size contradicts entry indices");
                        return report;
                    }
                    if (++witnesses >= 2)
                    {
                        foundLaterChunk = true;
                        break;
                    }
                }
            }
            for (const auto &[slot, expected] : arrayPointers)
            {
                uintptr_t current = 0;
                if (!memory_.ReadFreshBytes(slot, &current, sizeof(current)).Ok() || current != expected)
                {
                    report.incomplete = true;
                    report.failures.push_back("name array pointer snapshot changed or became unreadable");
                    return report;
                }
            }
            for (const auto &[field, expected] : arrayIndices)
            {
                uint32_t current = 0;
                if (!memory_.ReadFreshBytes(field, &current, sizeof(current)).Ok() || current != expected)
                {
                    report.incomplete = true;
                    report.failures.push_back("name array index snapshot changed or became unreadable");
                    return report;
                }
            }
            if (requireChunkWitness && witnesses < 2)
            {
                report.incomplete = true;
                report.failures.push_back("inferred name array chunk size lacks current index witnesses");
                return report;
            }
            arrayWitnesses = static_cast<int32_t>(witnesses);
            report.evidence.push_back(witnesses >= 2
                                          ? "name array chunk size corroborated by later entry indices"
                                          : "name array supplied chunk size has no later-chunk index witnesses");
        }

        report.tested = 1 + arrayWitnesses;
        report.valid = report.tested;
        report.confidence = 1.0;
        report.accepted = true;
        if (layout.kind == NameContainerKind::Array)
            report.evidence.push_back("name entry zero decoded to None");
        if (layout.kind == NameContainerKind::Pool)
        {
            uintptr_t entry = entry0;
            size_t consumed = 0;
            int knownNames = 0;
            const char *stopReason = "sample-limit";
            const uint32_t entriesPerBlock = uint32_t{1} << layout.pool.blocksBit;
            if (entriesPerBlock > std::numeric_limits<size_t>::max() / static_cast<size_t>(layout.pool.entryStride))
            {
                report.accepted = false;
                report.failures.push_back("name pool block size overflows");
                return report;
            }
            const size_t blockSize = static_cast<size_t>(entriesPerBlock) * static_cast<size_t>(layout.pool.entryStride);
            const uint64_t readFailuresBefore = memory_.Stats().failures;
            const uint64_t blockIndexLimit = uint64_t{1} << (31 - layout.pool.blocksBit);
            const auto addresses = layout.pool.Locate(root);
            std::array<uint32_t, 2> boundary{};
            size_t publishedBytes = blockSize;
            if (layout.pool.HasPublicationBoundary())
            {
                if (!addresses ||
                    !memory_.ReadFreshBytes(addresses->currentBlock, &boundary[0], sizeof(boundary[0])).Ok() ||
                    !memory_.ReadFreshBytes(addresses->byteCursor, &boundary[1], sizeof(boundary[1])).Ok() ||
                    boundary[0] >= blockIndexLimit || boundary[1] > blockSize ||
                    boundary[1] % static_cast<uint32_t>(layout.pool.entryStride) != 0)
                {
                    report.accepted = false;
                    report.failures.push_back("name pool publication boundary is invalid or unreadable");
                    return report;
                }
                if (boundary[0] == 0)
                    publishedBytes = boundary[1];
            }
            constexpr auto &known = ::nextdumper::common::kUeHardcodedNames;
            report.accepted = false;
            report.tested = 0;
            report.valid = 0;
            for (int sample = 0; sample < 16; ++sample)
            {
                if (consumed >= publishedBytes ||
                    static_cast<size_t>(layout.pool.entryHeaderOffset) > publishedBytes - consumed ||
                    sizeof(uint16_t) > publishedBytes - consumed - static_cast<size_t>(layout.pool.entryHeaderOffset))
                {
                    stopReason = "published-boundary";
                    break;
                }
                ++report.tested;
                const auto headerAddress = Add(entry, static_cast<uintptr_t>(layout.pool.entryHeaderOffset));
                uint16_t header = 0;
                if (!headerAddress || !memory_.Read(*headerAddress, header))
                {
                    stopReason = "header-unreadable";
                    break;
                }
                header = decode.nameHeader(header, *headerAddress);
                const size_t length = header >> layout.pool.entryLengthShift;
                const size_t width = (header & layout.pool.entryWideMask) != 0 ? 2 : 1;
                if (length == 0 || length > 1024)
                {
                    stopReason = "invalid-length";
                    break;
                }
                const size_t extent = static_cast<size_t>(layout.pool.entryStringOffset) + length * width;
                const size_t stride = static_cast<size_t>(layout.pool.entryStride);
                const size_t advance = (extent + stride - 1) / stride * stride;
                if (advance > publishedBytes - consumed)
                {
                    stopReason = "block-boundary";
                    break;
                }
                std::string text;
                if (!ReadEntry(entry, layout, decode, text) || text.empty() ||
                    (sample == 0 && text != "None") ||
                    !std::all_of(text.begin(), text.end(), [](unsigned char c)
                                 { return c >= 0x20 && c <= 0x7E; }))
                {
                    stopReason = "entry-unreadable-or-invalid-text";
                    break;
                }
                ++report.valid;
                knownNames += std::find(std::begin(known), std::end(known), std::string_view(text)) != std::end(known) ? 1 : 0;
                const auto next = Add(entry, advance);
                if (!next)
                {
                    stopReason = "address-overflow";
                    break;
                }
                entry = decode.nameEntry(*next, *next);
                consumed += advance;
            }
            report.confidence = report.tested > 0 ? static_cast<double>(report.valid) / report.tested : 0;
            report.accepted = report.valid >= 8 && knownNames >= 3 && report.confidence == 1.0;
            if (report.valid >= 8 && knownNames >= 3 &&
                (std::string_view(stopReason) == "header-unreadable" || memory_.Stats().failures != readFailuresBefore))
                report.incomplete = true;
            if (report.accepted && layout.pool.HasPublicationBoundary())
            {
                uint32_t current = 0;
                uint32_t cursor = 0;
                const bool readable = addresses && memory_.ReadFreshBytes(addresses->currentBlock, &current, sizeof(current)).Ok() &&
                                      memory_.ReadFreshBytes(addresses->byteCursor, &cursor, sizeof(cursor)).Ok();
                report.incomplete = report.incomplete || !readable || current != boundary[0] || cursor != boundary[1];
                report.accepted = readable && current == boundary[0] && cursor == boundary[1] &&
                                  static_cast<uint64_t>(current) < blockIndexLimit && cursor <= blockSize &&
                                  cursor % static_cast<uint32_t>(layout.pool.entryStride) == 0 &&
                                  (current != 0 || cursor >= consumed);
                uintptr_t publishedBlock = 0;
                if (report.accepted)
                {
                    const auto slot = addresses ? Scaled(addresses->blocks, static_cast<int32_t>(current),
                                                         static_cast<int32_t>(sizeof(uintptr_t)))
                                                : std::nullopt;
                    report.accepted = slot && memory_.ReadFreshBytes(*slot, &publishedBlock, sizeof(publishedBlock)).Ok();
                    report.incomplete = report.incomplete || !report.accepted;
                    if (report.accepted)
                    {
                        publishedBlock = decode.nameBlocks(publishedBlock, *slot);
                        report.accepted = publishedBlock != 0 && memory_.IsReadable(publishedBlock, sizeof(uint16_t));
                    }
                }
                report.evidence.push_back("name pool publication boundary current_block=" + std::to_string(current) +
                                          " byte_cursor=" + std::to_string(cursor) +
                                          " published_block=" + Hex(publishedBlock) +
                                          " readable=" + std::to_string(readable) +
                                          " validated=" + std::to_string(report.accepted));
                if (!report.accepted)
                    report.failures.push_back("name pool publication boundary failed validation");
            }
            report.evidence.push_back("name pool sequential entries=" + std::to_string(report.valid) +
                                      " known_names=" + std::to_string(knownNames) +
                                      " stride=" + std::to_string(layout.pool.entryStride) +
                                      " consumed_bytes=" + std::to_string(consumed) +
                                      " stop_reason=" + stopReason);
            if (!report.accepted && report.failures.empty())
                report.failures.push_back("name pool stride/header failed sequential name validation");
        }
        if (memory_.AddressSpaceGeneration() != generation)
        {
            report.accepted = false;
            report.incomplete = true;
            report.failures.push_back("address-space generation changed during name probe");
        }
        return report;
    }
} // namespace nextdumper::binding
