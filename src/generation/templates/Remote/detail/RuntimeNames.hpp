#pragma once

#include "../Runtime.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace NextDumper
{

    [[nodiscard]] inline ReadStatus RemoteRuntime::LocateNameEntry(std::int32_t index, TargetAddress &entry,
                                                                   std::size_t &available)
    {
        entry = 0;
        available = 0;
        if (index < 0)
            return ReadStatus::InvalidIndex;
        if (binding_.names.kind == NameStoreKind::Array)
        {
            const auto &layout = binding_.names;
            if (layout.elementsPerChunk <= 0)
                return ReadStatus::InvalidHeader;
            if (layout.numElementsOffset >= 0)
            {
                TargetAddress countAddress = 0;
                std::int32_t count = 0;
                if (!Add(nameRoot_, static_cast<std::uint32_t>(layout.numElementsOffset), countAddress))
                    return ReadStatus::AddressOverflow;
                const ReadResult read = ReadExact(countAddress, &count, sizeof(count));
                if (!read.Ok())
                    return read.status;
                if (count < 0 || static_cast<std::size_t>(count) > options_.maxNameEntries || index >= count)
                    return ReadStatus::InvalidHeader;
            }
            const std::int32_t chunkIndex = index / layout.elementsPerChunk;
            const std::int32_t within = index % layout.elementsPerChunk;
            TargetAddress chunksAddress = 0, chunkSlot = 0, chunk = 0, entrySlot = 0;
            if (!Add(nameRoot_, static_cast<std::uint32_t>(layout.chunksOffset), chunksAddress) ||
                !AddScaled(chunksAddress, chunkIndex, binding_.pointerWidth, chunkSlot))
                return ReadStatus::AddressOverflow;
            ReadStatus status = ReadPointer(chunkSlot, chunk);
            if (status != ReadStatus::Ok)
                return status;
            if (!chunk)
                return ReadStatus::InvalidReference;
            if (!AddScaled(chunk, within, binding_.pointerWidth, entrySlot))
                return ReadStatus::AddressOverflow;
            TargetAddress candidate = 0;
            status = ReadPointer(entrySlot, candidate);
            if (status != ReadStatus::Ok)
                return status;
            if (!candidate)
                return ReadStatus::InvalidReference;
            TargetAddress indexAddress = 0;
            std::uint32_t rawIndex = 0;
            if (!Add(candidate, static_cast<std::uint32_t>(layout.entryIndexOffset), indexAddress))
                return ReadStatus::AddressOverflow;
            const ReadResult read = ReadExact(indexAddress, &rawIndex, sizeof(rawIndex));
            if (!read.Ok())
                return read.status;
            if ((rawIndex >> 1) != static_cast<std::uint32_t>(index))
                return ReadStatus::InvalidIndex;
            entry = candidate;
            available = 2048;
            return ReadStatus::Ok;
        }

        const auto &layout = binding_.names;
        if (layout.blocksBit <= 0 || layout.blocksBit > 31 || layout.entryStride <= 0)
            return ReadStatus::InvalidHeader;
        const std::uint32_t stable = static_cast<std::uint32_t>(index);
        const std::uint32_t entriesPerBlock = std::uint32_t{1} << layout.blocksBit;
        const std::int32_t blockIndex = static_cast<std::int32_t>(stable >> layout.blocksBit);
        const std::int32_t entryIndex = static_cast<std::int32_t>(stable & (entriesPerBlock - 1u));
        const std::uint64_t blockIndexLimit = layout.hasPublicationBoundary
                                                  ? std::uint64_t{1} << (31 - layout.blocksBit)
                                                  : 8192;
        if (static_cast<std::uint64_t>(blockIndex) >= blockIndexLimit)
            return ReadStatus::InvalidIndex;
        if (entriesPerBlock > std::numeric_limits<std::size_t>::max() / static_cast<std::size_t>(layout.entryStride))
            return ReadStatus::AddressOverflow;
        const std::size_t blockSize =
            static_cast<std::size_t>(entriesPerBlock) * static_cast<std::size_t>(layout.entryStride);
        if (blockSize > std::numeric_limits<std::uint32_t>::max())
            return ReadStatus::InvalidHeader;
        const std::size_t offset = static_cast<std::size_t>(entryIndex) * static_cast<std::size_t>(layout.entryStride);
        std::size_t usedBytes = blockSize;
        TargetAddress blocks = 0;
        if (!Add(nameRoot_, static_cast<std::uint32_t>(layout.blocksOffset), blocks))
            return ReadStatus::AddressOverflow;
        if (layout.hasPublicationBoundary)
        {
            TargetAddress currentAddress = 0, cursorAddress = 0;
            std::uint32_t current = 0, cursor = 0;
            if (!AddSigned(blocks, layout.currentBlockFromBlocks, currentAddress) ||
                !AddSigned(blocks, layout.byteCursorFromBlocks, cursorAddress))
                return ReadStatus::AddressOverflow;
            ReadResult read = ReadExact(currentAddress, &current, sizeof(current));
            if (!read.Ok())
                return read.status;
            read = ReadExact(cursorAddress, &cursor, sizeof(cursor));
            if (!read.Ok())
                return read.status;
            if (static_cast<std::uint64_t>(current) >= blockIndexLimit || cursor > blockSize ||
                cursor % static_cast<std::uint32_t>(layout.entryStride) != 0 ||
                static_cast<std::uint32_t>(blockIndex) > current)
                return ReadStatus::InvalidHeader;
            if (static_cast<std::uint32_t>(blockIndex) == current)
                usedBytes = cursor;
        }
        if (offset >= usedBytes || usedBytes - offset < static_cast<std::size_t>(layout.poolStringOffset))
            return ReadStatus::InvalidHeader;
        TargetAddress blockSlot = 0, block = 0;
        if (!AddScaled(blocks, blockIndex, binding_.pointerWidth, blockSlot))
            return ReadStatus::AddressOverflow;
        const ReadStatus status = ReadPointer(blockSlot, block);
        if (status != ReadStatus::Ok)
            return status;
        if (!block)
            return ReadStatus::InvalidReference;
        if (!AddScaled(block, entryIndex, layout.entryStride, entry))
            return ReadStatus::AddressOverflow;
        available = usedBytes - offset;
        return ReadStatus::Ok;
    }

    [[nodiscard]] inline bool RemoteRuntime::AddSigned(TargetAddress base, std::int32_t offset, TargetAddress &out)
    {
        if (!base)
            return false;
        if (offset < 0)
        {
            const std::uint64_t magnitude = static_cast<std::uint64_t>(-static_cast<std::int64_t>(offset));
            if (magnitude > base)
                return false;
            out = static_cast<TargetAddress>(base - magnitude);
            return true;
        }
        return Add(base, static_cast<std::uint32_t>(offset), out);
    }

    [[nodiscard]] inline ReadStatus RemoteRuntime::ReadNameEntry(std::int32_t index, std::string &name,
                                                                 std::size_t depth)
    {
        if (depth >= 32)
            return ReadStatus::LimitExceeded;
        if (const auto cached = nameCache_.find(index); cached != nameCache_.end())
        {
            name = cached->second;
            return ReadStatus::Ok;
        }
        TargetAddress entry = 0;
        std::size_t available = 0;
        ReadStatus status = LocateNameEntry(index, entry, available);
        if (status != ReadStatus::Ok)
            return status;
        if (binding_.names.kind == NameStoreKind::Array)
        {
            TargetAddress indexAddress = 0, stringAddress = 0;
            std::uint32_t rawIndex = 0;
            if (!Add(entry, static_cast<std::uint32_t>(binding_.names.entryIndexOffset), indexAddress) ||
                !Add(entry, static_cast<std::uint32_t>(binding_.names.entryStringOffset), stringAddress))
                return ReadStatus::AddressOverflow;
            const ReadResult read = ReadExact(indexAddress, &rawIndex, sizeof(rawIndex));
            if (!read.Ok())
                return read.status;
            if ((rawIndex >> 1) != static_cast<std::uint32_t>(index))
                return ReadStatus::InvalidIndex;
            const bool wide = (rawIndex & 1u) != 0;
            status = ReadTerminatedNameText(stringAddress, wide, name);
            if (status != ReadStatus::Ok)
                return status;
        }
        else
        {
            const auto &layout = binding_.names;
            TargetAddress headerAddress = 0, stringAddress = 0;
            std::uint16_t header = 0;
            if (!Add(entry, static_cast<std::uint32_t>(layout.entryHeaderOffset), headerAddress) ||
                !Add(entry, static_cast<std::uint32_t>(layout.poolStringOffset), stringAddress))
                return ReadStatus::AddressOverflow;
            const std::size_t headerOffset = static_cast<std::size_t>(layout.entryHeaderOffset);
            if (headerOffset > available || sizeof(header) > available - headerOffset)
                return ReadStatus::InvalidHeader;
            const ReadResult read = ReadExact(headerAddress, &header, sizeof(header));
            if (!read.Ok())
                return read.status;
            const std::size_t length = header >> layout.entryLengthShift;
            if (length > 1024)
                return ReadStatus::InvalidHeader;
            if (length == 0)
            {
                if (binding_.fname.numberInline ||
                    (layout.entryHeaderOffset != 0 && layout.entryHeaderOffset != 4) ||
                    layout.poolStringOffset != layout.entryHeaderOffset + static_cast<std::int32_t>(sizeof(header)))
                    return ReadStatus::InvalidHeader;
                const std::int32_t indexOffset = layout.entryHeaderOffset + static_cast<std::int32_t>(sizeof(header)) +
                                                 (layout.entryHeaderOffset == 4 ? static_cast<std::int32_t>(sizeof(header)) : 0);
                TargetAddress baseIndexAddress = 0, numberAddress = 0;
                std::int32_t baseIndex = -1;
                std::uint32_t number = 0;
                if (static_cast<std::size_t>(indexOffset) + 8 > available)
                    return ReadStatus::InvalidHeader;
                if (!Add(entry, static_cast<std::uint32_t>(indexOffset), baseIndexAddress) ||
                    !Add(baseIndexAddress, sizeof(baseIndex), numberAddress))
                    return ReadStatus::AddressOverflow;
                ReadResult numberedRead = ReadExact(baseIndexAddress, &baseIndex, sizeof(baseIndex));
                if (!numberedRead.Ok())
                    return numberedRead.status;
                numberedRead = ReadExact(numberAddress, &number, sizeof(number));
                if (!numberedRead.Ok())
                    return numberedRead.status;
                if (baseIndex < 0 || baseIndex == index || number == 0)
                    return ReadStatus::InvalidHeader;
                TargetAddress baseEntry = 0;
                std::size_t baseAvailable = 0;
                numberedRead = LocateNameEntry(baseIndex, baseEntry, baseAvailable);
                if (numberedRead != ReadStatus::Ok)
                    return numberedRead;
                TargetAddress baseHeaderAddress = 0;
                std::uint16_t baseHeader = 0;
                if (!Add(baseEntry, static_cast<std::uint32_t>(layout.entryHeaderOffset), baseHeaderAddress))
                    return ReadStatus::AddressOverflow;
                numberedRead = ReadExact(baseHeaderAddress, &baseHeader, sizeof(baseHeader));
                if (!numberedRead.Ok())
                    return numberedRead;
                if ((baseHeader >> layout.entryLengthShift) == 0)
                    return ReadStatus::InvalidHeader;
                status = ReadNameEntry(baseIndex, name, depth + 1);
                if (status != ReadStatus::Ok)
                    return status;
                if (number > 0)
                    name += "_" + std::to_string(number - 1);
            }
            else
            {
                const bool wide = (header & layout.entryWideMask) != 0;
                const std::size_t bytes = length * (wide ? 2 : 1);
                if (layout.poolStringOffset < 0 || static_cast<std::size_t>(layout.poolStringOffset) > available ||
                    bytes > available - static_cast<std::size_t>(layout.poolStringOffset))
                    return ReadStatus::InvalidHeader;
                status = ReadNameText(stringAddress, length, wide, name);
                if (status != ReadStatus::Ok)
                    return status;
            }
        }
        if (nameCache_.size() < 65536)
            nameCache_.emplace(index, name);
        return ReadStatus::Ok;
    }

    [[nodiscard]] inline ReadStatus RemoteRuntime::ReadTerminatedNameText(TargetAddress address, bool wide,
                                                                          std::string &result) const
    {
        constexpr std::size_t maxCharacters = 1024;
        constexpr std::size_t windowCharacters = 64;
        const std::size_t width = wide ? sizeof(char16_t) : sizeof(std::uint8_t);
        std::vector<std::uint8_t> raw;
        raw.reserve(maxCharacters * width);
        std::size_t charactersRead = 0;
        std::vector<std::size_t> windows;
        const auto stable = [&](std::size_t byteCount)
        {
            std::array<std::uint8_t, windowCharacters * sizeof(char16_t)> bytes{};
            std::size_t offset = 0;
            for (const std::size_t windowBytes : windows)
            {
                const std::size_t count = std::min(windowBytes, byteCount - offset);
                TargetAddress readAddress = 0;
                if (count == 0 || !Add(address, static_cast<std::uint32_t>(offset), readAddress))
                    return ReadStatus::AddressOverflow;
                const ReadResult read = ReadExact(readAddress, bytes.data(), count);
                if (!read.Ok())
                    return read.status;
                if (std::memcmp(bytes.data(), raw.data() + offset, count) != 0)
                    return ReadStatus::Incomplete;
                offset += count;
                if (offset == byteCount)
                    return ReadStatus::Ok;
            }
            return ReadStatus::Incomplete;
        };

        while (charactersRead < maxCharacters)
        {
            std::size_t characters = std::min(windowCharacters, maxCharacters - charactersRead);
            bool completedWindow = false;
            ReadStatus lastStatus = ReadStatus::ReadFailure;
            while (characters != 0)
            {
                TargetAddress windowAddress = 0;
                if (!Add(address, static_cast<std::uint32_t>(charactersRead * width), windowAddress))
                    return ReadStatus::AddressOverflow;
                const std::size_t byteCount = characters * width;
                std::vector<std::uint8_t> window(byteCount);
                const ReadResult read = ReadExact(windowAddress, window.data(), window.size());
                if (!read.Ok())
                {
                    if (read.status != ReadStatus::ReadFailure && read.status != ReadStatus::PartialRead)
                        return read.status;
                    lastStatus = read.status;
                    characters /= 2;
                    continue;
                }
                windows.push_back(byteCount);
                raw.insert(raw.end(), window.begin(), window.end());
                charactersRead += characters;
                if (!wide)
                {
                    const auto end = std::find(raw.begin(), raw.end(), std::uint8_t{0});
                    if (end != raw.end())
                    {
                        const std::size_t byteCount = static_cast<std::size_t>(end - raw.begin()) + 1;
                        const ReadStatus stability = stable(byteCount);
                        if (stability != ReadStatus::Ok)
                            return stability;
                        std::vector<std::uint8_t> decoded(raw.begin(), end);
                        if (!binding_.decoding.nameText.Apply(decoded.data(), decoded.size(), decoded.size(), false))
                            return ReadStatus::Unsupported;
                        result.assign(decoded.begin(), decoded.end());
                        if (result.empty() || !::nextdumper::decoding::IsPrintableUtf8(result))
                            return ReadStatus::InvalidHeader;
                        return ReadStatus::Ok;
                    }
                }
                else
                {
                    std::vector<char16_t> rawText(raw.size() / sizeof(char16_t));
                    std::memcpy(rawText.data(), raw.data(), raw.size());
                    const auto end = std::find(rawText.begin(), rawText.end(), char16_t{0});
                    if (end != rawText.end())
                    {
                        const std::size_t length = static_cast<std::size_t>(end - rawText.begin());
                        const ReadStatus stability = stable((length + 1) * width);
                        if (stability != ReadStatus::Ok)
                            return stability;
                        std::vector<std::uint8_t> decoded(raw.begin(),
                                                          raw.begin() + static_cast<std::ptrdiff_t>(length * width));
                        if (!binding_.decoding.nameText.Apply(decoded.data(), decoded.size(), length, true))
                            return ReadStatus::Unsupported;
                        std::vector<char16_t> text(decoded.size() / sizeof(char16_t));
                        std::memcpy(text.data(), decoded.data(), decoded.size());
                        result.clear();
                        for (std::size_t index = 0; index < length; ++index)
                        {
                            std::uint32_t codePoint = text[index];
                            if (codePoint >= 0xD800 && codePoint <= 0xDBFF)
                            {
                                if (index + 1 >= length || text[index + 1] < 0xDC00 || text[index + 1] > 0xDFFF)
                                    return ReadStatus::InvalidHeader;
                                codePoint = 0x10000 + ((codePoint - 0xD800) << 10) +
                                            (static_cast<std::uint32_t>(text[++index]) - 0xDC00);
                            }
                            else if (codePoint >= 0xDC00 && codePoint <= 0xDFFF)
                                return ReadStatus::InvalidHeader;
                            AppendUtf8(result, codePoint);
                        }
                        if (result.empty() || !::nextdumper::decoding::IsPrintableUtf8(result))
                            return ReadStatus::InvalidHeader;
                        return ReadStatus::Ok;
                    }
                }
                completedWindow = true;
                break;
            }
            if (!completedWindow)
                return lastStatus;
        }
        return ReadStatus::InvalidHeader;
    }

    [[nodiscard]] inline ReadStatus RemoteRuntime::ReadNameText(TargetAddress address, std::size_t chars, bool wide,
                                                                std::string &result) const
    {
        if (chars == 0 || chars > 1024)
            return ReadStatus::InvalidHeader;
        if (!wide)
        {
            std::vector<std::uint8_t> bytes(chars);
            const ReadResult read = ReadExact(address, bytes.data(), bytes.size());
            if (!read.Ok())
                return read.status;
            if (!binding_.decoding.nameText.Apply(bytes.data(), bytes.size(), chars, false))
                return ReadStatus::Unsupported;
            const auto end = std::find(bytes.begin(), bytes.end(), std::uint8_t{0});
            if (end != bytes.end())
                return ReadStatus::InvalidHeader;
            result.assign(bytes.begin(), bytes.end());
            if (result.empty() || !::nextdumper::decoding::IsPrintableUtf8(result))
                return ReadStatus::InvalidHeader;
            return ReadStatus::Ok;
        }
        std::vector<char16_t> text(chars);
        const ReadResult read = ReadExact(address, text.data(), text.size() * sizeof(char16_t));
        if (!read.Ok())
            return read.status;
        if (!binding_.decoding.nameText.Apply(reinterpret_cast<std::uint8_t *>(text.data()),
                                              text.size() * sizeof(char16_t), chars, true))
            return ReadStatus::Unsupported;
        result.clear();
        for (std::size_t index = 0; index < text.size() && text[index] != 0; ++index)
        {
            std::uint32_t codePoint = text[index];
            if (codePoint >= 0xD800 && codePoint <= 0xDBFF)
            {
                if (index + 1 >= text.size() || text[index + 1] < 0xDC00 || text[index + 1] > 0xDFFF)
                    return ReadStatus::InvalidHeader;
                codePoint =
                    0x10000 + ((codePoint - 0xD800) << 10) + (static_cast<std::uint32_t>(text[++index]) - 0xDC00);
            }
            else if (codePoint >= 0xDC00 && codePoint <= 0xDFFF)
                return ReadStatus::InvalidHeader;
            AppendUtf8(result, codePoint);
        }
        if (result.empty() || !::nextdumper::decoding::IsPrintableUtf8(result))
            return ReadStatus::InvalidHeader;
        return ReadStatus::Ok;
    }

    inline void RemoteRuntime::AppendUtf8(std::string &output, std::uint32_t codePoint)
    {
        if (codePoint <= 0x7F)
            output.push_back(static_cast<char>(codePoint));
        else if (codePoint <= 0x7FF)
        {
            output.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
            output.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
        else if (codePoint <= 0xFFFF)
        {
            output.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
            output.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            output.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
        else if (codePoint <= 0x10FFFF)
        {
            output.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
            output.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
            output.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            output.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
    }

    [[nodiscard]] inline ReadStatus RemoteRuntime::ReadFName(TargetAddress address, std::string &result)
    {
        TargetAddress comparisonAddress = 0;
        std::int32_t comparisonIndex = -1;
        if (!Add(address, static_cast<std::uint32_t>(binding_.fname.comparisonIndex), comparisonAddress))
            return ReadStatus::AddressOverflow;
        ReadResult read = ReadExact(comparisonAddress, &comparisonIndex, sizeof(comparisonIndex));
        if (!read.Ok())
            return read.status;
        ReadStatus status = ReadNameEntry(comparisonIndex, result);
        if (status != ReadStatus::Ok)
            return status;
        if (binding_.casePreservingName && binding_.fname.displayIndex >= 0)
        {
            TargetAddress displayAddress = 0;
            std::int32_t displayIndex = -1;
            std::string display;
            if (!Add(address, static_cast<std::uint32_t>(binding_.fname.displayIndex), displayAddress))
                return ReadStatus::AddressOverflow;
            read = ReadExact(displayAddress, &displayIndex, sizeof(displayIndex));
            if (!read.Ok())
                return read.status;
            status = ReadNameEntry(displayIndex, display);
            if (status != ReadStatus::Ok)
                return status;
            result = std::move(display);
        }
        if (binding_.fname.numberInline && binding_.fname.number >= 0)
        {
            TargetAddress numberAddress = 0;
            std::uint32_t number = 0;
            if (!Add(address, static_cast<std::uint32_t>(binding_.fname.number), numberAddress))
                return ReadStatus::AddressOverflow;
            read = ReadExact(numberAddress, &number, sizeof(number));
            if (!read.Ok())
                return read.status;
            if (number > 0)
                result += "_" + std::to_string(number - 1);
        }
        return ReadStatus::Ok;
    }

} // namespace NextDumper
