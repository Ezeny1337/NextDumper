#include "nextdumper/ue/NameStoreReader.hpp"

#include <limits>
#include <algorithm>
#include <array>
#include <vector>

#include "nextdumper/decoding/NameTextCodec.hpp"

namespace nextdumper::ue
{
    namespace
    {
        std::optional<uintptr_t> AddOffset(uintptr_t address, uintptr_t offset)
        {
            if (address > std::numeric_limits<uintptr_t>::max() - offset)
                return std::nullopt;
            return address + offset;
        }

        std::optional<uintptr_t> AddScaled(uintptr_t address, int32_t index, int32_t stride)
        {
            if (index < 0 || stride <= 0)
                return std::nullopt;
            const uintptr_t uIndex = static_cast<uintptr_t>(index);
            const uintptr_t uStride = static_cast<uintptr_t>(stride);
            if (uIndex != 0 && uStride > std::numeric_limits<uintptr_t>::max() / uIndex)
                return std::nullopt;
            return AddOffset(address, uIndex * uStride);
        }

    } // namespace

    NameStoreReader::NameStoreReader(const IMemorySource &memory,
                                     uintptr_t root,
                                     const NameContainerLayout &layout,
                                     const DecodePlan &decode,
                                     const FNameSchema &fname,
                                     const EngineFeatures &features,
                                     bool allowOutlinedEntries)
        : memory_(memory), root_(root), layout_(layout), decode_(decode), fname_(fname),
          allowOutlinedEntries_(allowOutlinedEntries || features.outlineNumberName)
    {
    }

    std::optional<uintptr_t> NameStoreReader::ReadPointer(uintptr_t address) const
    {
        uintptr_t value = 0;
        if (!memory_.Read(address, value))
            return std::nullopt;
        return value;
    }

    std::optional<uintptr_t> NameStoreReader::EntryAt(int32_t index) const
    {
        const auto location = LocateEntry(index);
        return location ? std::optional<uintptr_t>(location->address) : std::nullopt;
    }

    std::optional<NameStoreReader::EntryLocation> NameStoreReader::LocateEntry(int32_t index) const
    {
        if (root_ == 0 || index < 0 || !layout_.IsValid())
            return std::nullopt;

        if (layout_.kind == NameContainerKind::Array)
        {
            if (decode_.nameText.RequiresLength())
                return std::nullopt;
            const NameArrayLayout &array = layout_.array;
            if (array.elementsPerChunk <= 0)
                return std::nullopt;
            if (array.numElementsOffset >= 0)
            {
                const auto countAddress = AddOffset(root_, static_cast<uintptr_t>(array.numElementsOffset));
                int32_t count = 0;
                if (!countAddress || !memory_.ReadFreshBytes(*countAddress, &count, sizeof(count)).Ok() ||
                    count < 0 || index >= count)
                    return std::nullopt;
            }
            const int32_t chunkIndex = index / array.elementsPerChunk;
            const int32_t withinChunk = index % array.elementsPerChunk;
            const auto chunksAddress = AddOffset(root_, static_cast<uintptr_t>(array.chunksOffset));
            if (!chunksAddress)
                return std::nullopt;
            const auto chunkSlot = AddScaled(*chunksAddress, chunkIndex, static_cast<int32_t>(sizeof(uintptr_t)));
            if (!chunkSlot)
                return std::nullopt;
            const auto rawChunk = ReadPointer(*chunkSlot);
            if (!rawChunk)
                return std::nullopt;
            const uintptr_t chunk = decode_.nameChunks(*rawChunk, *chunkSlot);
            if (chunk == 0 || !memory_.IsReadable(chunk, sizeof(uintptr_t)))
                return std::nullopt;
            const auto entrySlot = AddScaled(chunk, withinChunk, static_cast<int32_t>(sizeof(uintptr_t)));
            if (!entrySlot)
                return std::nullopt;
            const auto rawEntry = ReadPointer(*entrySlot);
            if (!rawEntry)
                return std::nullopt;
            const uintptr_t entry = decode_.nameEntry(*rawEntry, *entrySlot);
            const auto indexAddress = AddOffset(entry, static_cast<uintptr_t>(array.entryIndexOffset));
            uint32_t rawIndex = 0;
            if (entry == 0 || !indexAddress || !memory_.ReadFreshBytes(*indexAddress, &rawIndex, sizeof(rawIndex)).Ok() ||
                (decode_.nameEntryIndex(rawIndex, *indexAddress) >> 1) != static_cast<uint32_t>(index))
                return std::nullopt;
            return EntryLocation{entry, 2048};
        }

        const NamePoolLayout &pool = layout_.pool;
        if (pool.blocksBit <= 0 || pool.blocksBit > 31 || pool.entryStride <= 0)
            return std::nullopt;
        const uint32_t stable = static_cast<uint32_t>(index);
        const uint32_t entriesPerBlock = uint32_t{1} << pool.blocksBit;
        const int32_t blockIndex = static_cast<int32_t>(stable >> pool.blocksBit);
        const int32_t entryIndex = static_cast<int32_t>(stable & (entriesPerBlock - 1u));
        const uint64_t blockIndexLimit = pool.HasPublicationBoundary() ? uint64_t{1} << (31 - pool.blocksBit) : 8192;
        if (static_cast<uint64_t>(blockIndex) >= blockIndexLimit ||
            entriesPerBlock > std::numeric_limits<size_t>::max() / static_cast<size_t>(pool.entryStride))
            return std::nullopt;
        const size_t blockSize = static_cast<size_t>(entriesPerBlock) * static_cast<size_t>(pool.entryStride);
        if (blockSize > std::numeric_limits<uint32_t>::max())
            return std::nullopt;
        const size_t offset = static_cast<size_t>(entryIndex) * static_cast<size_t>(pool.entryStride);
        const auto addresses = pool.Locate(root_);
        if (!addresses)
            return std::nullopt;
        size_t usedBytes = blockSize;
        if (pool.HasPublicationBoundary())
        {
            const uint64_t generation = memory_.AddressSpaceGeneration();
            if (generation != boundaryGeneration_)
            {
                currentBlock_.reset();
                boundaryGeneration_ = generation;
            }
            // 缓存余量不足最大受支持条目时先重读发布边界，避免旧 cursor 截断新条目
            const size_t maxEntryBytes = static_cast<size_t>(pool.entryStringOffset) + 2u * 1024u;
            if (!currentBlock_ || static_cast<uint32_t>(blockIndex) > *currentBlock_ ||
                (static_cast<uint32_t>(blockIndex) == *currentBlock_ &&
                 (offset >= byteCursor_ || maxEntryBytes > byteCursor_ - offset)))
            {
                uint32_t current = 0;
                uint32_t cursor = static_cast<uint32_t>(blockSize);
                const std::array<memory::ReadRequest, 2> requests{{{addresses->currentBlock, &current, sizeof(current)}, {addresses->byteCursor, &cursor, sizeof(cursor)}}};
                std::array<memory::ReadResult, 2> reads{};
                if (!memory_.ReadBatch(requests, reads, true) || !reads[0].Ok() || !reads[1].Ok() ||
                    static_cast<uint64_t>(current) >= blockIndexLimit || cursor > blockSize ||
                    cursor % static_cast<uint32_t>(pool.entryStride) != 0)
                {
                    currentBlock_.reset();
                    return std::nullopt;
                }
                currentBlock_ = current;
                byteCursor_ = cursor;
            }
            if (static_cast<uint32_t>(blockIndex) > *currentBlock_)
                return std::nullopt;
            if (static_cast<uint32_t>(blockIndex) == *currentBlock_)
                usedBytes = byteCursor_;
        }
        if (offset >= usedBytes || usedBytes - offset < static_cast<size_t>(pool.entryStringOffset))
            return std::nullopt;
        const auto blockSlot = AddScaled(addresses->blocks, blockIndex, static_cast<int32_t>(sizeof(uintptr_t)));
        if (!blockSlot)
            return std::nullopt;
        const auto rawBlock = ReadPointer(*blockSlot);
        if (!rawBlock)
            return std::nullopt;
        const uintptr_t block = decode_.nameBlocks(*rawBlock, *blockSlot);
        if (block == 0)
            return std::nullopt;
        const auto entryOffset = AddScaled(block, entryIndex, pool.entryStride);
        if (!entryOffset || !memory_.IsReadable(*entryOffset, sizeof(uint16_t)))
            return std::nullopt;
        return EntryLocation{decode_.nameEntry(*entryOffset, *entryOffset), usedBytes - offset};
    }

    std::optional<std::string> NameStoreReader::ReadBytesAsUtf8(uintptr_t address, size_t length) const
    {
        if (length == 0 || length > 1024)
            return std::nullopt;
        std::vector<uint8_t> bytes(length);
        if (!memory_.ReadBytes(address, bytes.data(), bytes.size()).Ok())
            return std::nullopt;
        if (!decode_.nameText(bytes, address, false))
            return std::nullopt;
        size_t end = 0;
        while (end < bytes.size() && bytes[end] != 0)
            ++end;
        return std::string(reinterpret_cast<const char *>(bytes.data()), end);
    }

    std::optional<std::string> NameStoreReader::ReadUtf16AsUtf8(uintptr_t address, size_t length) const
    {
        if (length == 0 || length > 1024)
            return std::nullopt;
        std::vector<uint8_t> bytes(length * sizeof(char16_t));
        if (!memory_.ReadBytes(address, bytes.data(), bytes.size()).Ok())
            return std::nullopt;
        if (!decode_.nameText(bytes, address, true))
            return std::nullopt;
        std::string result;
        if (!decoding::DecodeUtf16LeToUtf8(bytes.data(), bytes.size(), result))
            return std::nullopt;
        return result;
    }

    std::optional<std::string> NameStoreReader::ReadNullTerminatedText(uintptr_t address, bool wide) const
    {
        constexpr size_t maxCharacters = 1024;
        constexpr size_t windowCharacters = 64;
        const size_t width = wide ? sizeof(char16_t) : sizeof(uint8_t);
        std::vector<uint8_t> raw;
        raw.reserve(maxCharacters * width);
        size_t charactersRead = 0;
        const uint64_t generation = memory_.AddressSpaceGeneration();
        const auto stable = [&](size_t byteCount)
        {
            std::array<uint8_t, 64> bytes{};
            for (size_t offset = 0; offset < byteCount;)
            {
                size_t count = std::min(bytes.size(), byteCount - offset);
                count -= count % width;
                const auto readAddress = AddOffset(address, static_cast<uintptr_t>(offset));
                if (!readAddress)
                    return false;
                while (count >= width && !memory_.IsReadable(*readAddress, count))
                    count = (count / 2) / width * width;
                if (count < width || memory_.AddressSpaceGeneration() != generation ||
                    !memory_.ReadFreshBytes(*readAddress, bytes.data(), count).Ok() ||
                    std::memcmp(bytes.data(), raw.data() + offset, count) != 0 ||
                    !memory_.ReadBytes(*readAddress, bytes.data(), count).Ok() ||
                    std::memcmp(bytes.data(), raw.data() + offset, count) != 0)
                    return false;
                offset += count;
            }
            return memory_.AddressSpaceGeneration() == generation;
        };

        while (charactersRead < maxCharacters)
        {
            size_t characters = std::min(windowCharacters, maxCharacters - charactersRead);
            bool completedWindow = false;
            while (characters != 0)
            {
                const size_t byteOffset = charactersRead * width;
                const auto windowAddress = AddOffset(address, static_cast<uintptr_t>(byteOffset));
                const size_t byteCount = characters * width;
                if (!windowAddress)
                    return std::nullopt;
                if (!memory_.IsReadable(*windowAddress, byteCount))
                {
                    characters /= 2;
                    continue;
                }

                std::vector<uint8_t> window(byteCount);
                // 探索窗口不进入采集快照，找到终止符后才提交名称实际占用的字节
                if (memory_.AddressSpaceGeneration() != generation ||
                    !memory_.ReadFreshBytes(*windowAddress, window.data(), window.size()).Ok())
                    return std::nullopt;
                raw.insert(raw.end(), window.begin(), window.end());
                charactersRead += characters;
                if (!wide)
                {
                    const auto end = std::find(raw.begin(), raw.end(), uint8_t{0});
                    if (end != raw.end())
                    {
                        const size_t byteCount = static_cast<size_t>(end - raw.begin()) + 1;
                        if (!stable(byteCount))
                            return std::nullopt;
                        std::vector<uint8_t> decoded(raw.begin(), end);
                        if (!decode_.nameText(decoded, address, false))
                            return std::nullopt;
                        return std::string(decoded.begin(), decoded.end());
                    }
                }
                else
                {
                    size_t end = 0;
                    while (end + sizeof(char16_t) <= raw.size())
                    {
                        if (raw[end] == 0 && raw[end + 1] == 0)
                            break;
                        end += sizeof(char16_t);
                    }
                    if (end + sizeof(char16_t) <= raw.size())
                    {
                        if (!stable(end + sizeof(char16_t)))
                            return std::nullopt;
                        std::vector<uint8_t> decoded(raw.begin(), raw.begin() + static_cast<ptrdiff_t>(end));
                        if (!decode_.nameText(decoded, address, true))
                            return std::nullopt;
                        std::string result;
                        if (!decoding::DecodeUtf16LeToUtf8(decoded.data(), decoded.size(), result))
                            return std::nullopt;
                        return result;
                    }
                }
                completedWindow = true;
                break;
            }
            if (!completedWindow)
                return std::nullopt;
        }
        return std::nullopt;
    }

    std::optional<std::string> NameStoreReader::ReadEntry(uintptr_t entry, size_t depth, size_t available,
                                                          int32_t expectedIndex) const
    {
        if (entry == 0 || depth >= 32)
            return std::nullopt;

        if (layout_.kind == NameContainerKind::Array)
        {
            const NameArrayLayout &array = layout_.array;
            uint32_t rawIndex = 0;
            const auto indexAddress = AddOffset(entry, static_cast<uintptr_t>(array.entryIndexOffset));
            const auto stringAddress = AddOffset(entry, static_cast<uintptr_t>(array.entryStringOffset));
            if (!indexAddress || !stringAddress || !memory_.ReadFreshBytes(*indexAddress, &rawIndex, sizeof(rawIndex)).Ok())
                return std::nullopt;
            const uint32_t indexField = decode_.nameEntryIndex(rawIndex, *indexAddress);
            if (expectedIndex < 0 || (indexField >> 1) != static_cast<uint32_t>(expectedIndex))
                return std::nullopt;
            const bool wide = (indexField & 1u) != 0;
            return ReadNullTerminatedText(*stringAddress, wide);
        }

        const NamePoolLayout &pool = layout_.pool;
        uint16_t rawHeader = 0;
        const auto headerAddress = AddOffset(entry, static_cast<uintptr_t>(pool.entryHeaderOffset));
        const auto stringAddress = AddOffset(entry, static_cast<uintptr_t>(pool.entryStringOffset));
        const size_t headerOffset = static_cast<size_t>(pool.entryHeaderOffset);
        if (headerOffset > available || sizeof(rawHeader) > available - headerOffset ||
            !headerAddress || !stringAddress || !memory_.Read(*headerAddress, rawHeader))
            return std::nullopt;
        const uint16_t header = decode_.nameHeader(rawHeader, *headerAddress);
        const int32_t length = static_cast<int32_t>(header >> pool.entryLengthShift);
        if (length > 1024)
            return std::nullopt;
        if (length == 0)
        {
            const auto numbered = ReadNumberedPayload(expectedIndex, available);
            if (!numbered)
                return std::nullopt;
            const auto baseEntry = LocateEntry(numbered->first);
            auto base = baseEntry ? ReadEntry(baseEntry->address, depth + 1, baseEntry->available, numbered->first)
                                  : std::nullopt;
            if (!base)
                return std::nullopt;
            *base += "_" + std::to_string(numbered->second - 1);
            return base;
        }
        const bool wide = (header & pool.entryWideMask) != 0;
        const size_t stringOffset = static_cast<size_t>(pool.entryStringOffset);
        const size_t bytes = static_cast<size_t>(length) * (wide ? 2u : 1u);
        if (stringOffset > available || bytes > available - stringOffset)
            return std::nullopt;
        if (wide)
            return ReadUtf16AsUtf8(*stringAddress, static_cast<size_t>(length));
        return ReadBytesAsUtf8(*stringAddress, static_cast<size_t>(length));
    }

    std::optional<std::string> NameStoreReader::ReadName(int32_t index) const
    {
        const auto entry = LocateEntry(index);
        return entry ? ReadEntry(entry->address, 0, entry->available, index) : std::nullopt;
    }

    std::optional<std::pair<int32_t, uint32_t>> NameStoreReader::ReadNumberedPayload(int32_t index,
                                                                                     size_t available) const
    {
        if (!allowOutlinedEntries_ || layout_.kind != NameContainerKind::Pool)
            return std::nullopt;
        const NamePoolLayout &pool = layout_.pool;
        if ((pool.entryHeaderOffset != 0 && pool.entryHeaderOffset != 4) ||
            pool.entryStringOffset != pool.entryHeaderOffset + static_cast<int32_t>(sizeof(uint16_t)))
            return std::nullopt;
        uint16_t rawHeader = 0;
        const auto location = LocateEntry(index);
        if (!location)
            return std::nullopt;
        const auto actualHeaderAddress = AddOffset(location->address, static_cast<uintptr_t>(pool.entryHeaderOffset));
        if (!actualHeaderAddress || !memory_.Read(*actualHeaderAddress, rawHeader))
            return std::nullopt;
        const uint16_t header = decode_.nameHeader(rawHeader, *actualHeaderAddress);
        if ((header >> pool.entryLengthShift) != 0 || (header & pool.entryWideMask) != 0)
            return std::nullopt;
        const size_t payloadOffset = static_cast<size_t>(pool.entryHeaderOffset) + sizeof(uint16_t) +
                                     (pool.entryHeaderOffset == 4 ? sizeof(uint16_t) : 0u);
        if (pool.blocksBit <= 0 || pool.blocksBit > 31 || pool.entryStride <= 0)
            return std::nullopt;
        const size_t entryOffset = static_cast<size_t>(index) & ((size_t{1} << pool.blocksBit) - 1u);
        if (entryOffset > std::numeric_limits<size_t>::max() / static_cast<size_t>(pool.entryStride))
            return std::nullopt;
        const size_t entryOffsetBytes = entryOffset * static_cast<size_t>(pool.entryStride);
        if (entryOffsetBytes > available || payloadOffset > available - entryOffsetBytes ||
            2 * sizeof(uint32_t) > available - entryOffsetBytes - payloadOffset)
            return std::nullopt;
        const auto indexAddress = AddOffset(location->address, static_cast<uintptr_t>(payloadOffset));
        const auto numberAddress = indexAddress ? AddOffset(*indexAddress, sizeof(uint32_t)) : std::nullopt;
        if (!indexAddress || !numberAddress)
            return std::nullopt;
        int32_t rawIndex = 0;
        uint32_t rawNumber = 0;
        const std::array<memory::ReadRequest, 2> requests{{{*indexAddress, &rawIndex, sizeof(rawIndex)},
                                                           {*numberAddress, &rawNumber, sizeof(rawNumber)}}};
        std::array<memory::ReadResult, 2> reads{};
        if (!memory_.ReadBatch(requests, reads) || !reads[0].Ok() || !reads[1].Ok())
            return std::nullopt;
        const int32_t baseIndex = decode_.nameIndex(rawIndex, *indexAddress);
        const uint32_t number = decode_.nameNumber(rawNumber, *numberAddress);
        if (baseIndex < 0 || baseIndex == index || number == 0)
            return std::nullopt;
        const auto base = LocateEntry(baseIndex);
        if (!base)
            return std::nullopt;
        uint16_t rawBaseHeader = 0;
        const auto baseHeaderAddress = AddOffset(base->address, static_cast<uintptr_t>(pool.entryHeaderOffset));
        if (!baseHeaderAddress || !memory_.Read(*baseHeaderAddress, rawBaseHeader) ||
            (decode_.nameHeader(rawBaseHeader, *baseHeaderAddress) >> pool.entryLengthShift) == 0)
            return std::nullopt;
        return std::pair{baseIndex, number};
    }

    std::optional<uint32_t> NameStoreReader::ReadOutlinedNumber(int32_t index) const
    {
        const auto entry = LocateEntry(index);
        if (!entry)
            return std::nullopt;
        const auto numbered = ReadNumberedPayload(index, entry->available);
        if (!numbered || !ReadName(numbered->first))
            return std::nullopt;
        return numbered->second;
    }

    std::optional<std::string> NameStoreReader::ReadFName(uintptr_t fnameAddress) const
    {
        if (!fnameAddress || fname_.comparisonIndex < 0)
            return std::nullopt;
        std::array<uint32_t, 3> values{};
        std::array<memory::ReadRequest, 3> requests{};
        std::array<memory::ReadResult, 3> reads{};
        const auto comparison = AddOffset(fnameAddress, static_cast<uintptr_t>(fname_.comparisonIndex));
        if (!comparison)
            return std::nullopt;
        size_t count = 1;
        requests[0] = {*comparison, &values[0], sizeof(uint32_t)};
        std::optional<uintptr_t> display, number;
        if (fname_.displayIndex >= 0)
        {
            display = AddOffset(fnameAddress, static_cast<uintptr_t>(fname_.displayIndex));
            if (!display)
                return std::nullopt;
            requests[count++] = {*display, &values[1], sizeof(uint32_t)};
        }
        if (fname_.numberLayout == FNameNumberLayout::Inline && fname_.number >= 0)
        {
            number = AddOffset(fnameAddress, static_cast<uintptr_t>(fname_.number));
            if (!number)
                return std::nullopt;
            requests[count++] = {*number, &values[2], sizeof(uint32_t)};
        }
        if (!memory_.ReadBatch({requests.data(), count}, {reads.data(), count}) ||
            std::any_of(reads.begin(), reads.begin() + static_cast<ptrdiff_t>(count),
                        [](const auto &read)
                        { return !read.Ok(); }))
            return std::nullopt;
        int32_t rawComparison = 0;
        std::memcpy(&rawComparison, &values[0], sizeof(rawComparison));
        auto name = ReadName(decode_.nameIndex(rawComparison, *comparison));
        if (!name)
            return std::nullopt;
        if (display)
        {
            int32_t rawDisplay = 0;
            std::memcpy(&rawDisplay, &values[1], sizeof(rawDisplay));
            const auto displayName = ReadName(decode_.nameIndex(rawDisplay, *display));
            if (!displayName || displayName->empty())
                return std::nullopt;
            *name = *displayName;
        }
        if (number)
        {
            const uint32_t decoded = decode_.nameNumber(values[2], *number);
            if (decoded > 0)
                *name += "_" + std::to_string(decoded - 1);
        }
        return name;
    }

    std::optional<std::string> NameStoreReader::ReadComparisonName(uintptr_t fnameAddress) const
    {
        if (fnameAddress == 0 || fname_.comparisonIndex < 0)
            return std::nullopt;
        const auto indexAddress = AddOffset(fnameAddress, static_cast<uintptr_t>(fname_.comparisonIndex));
        if (!indexAddress)
            return std::nullopt;
        int32_t rawIndex = 0;
        if (!memory_.Read(*indexAddress, rawIndex))
            return std::nullopt;
        const int32_t index = decode_.nameIndex(rawIndex, *indexAddress);
        return ReadName(index);
    }
} // namespace nextdumper::ue
