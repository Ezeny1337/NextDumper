#include "nextdumper/analysis/ContractValidator.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <iterator>
#include <optional>
#include <set>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "nextdumper/common/Hex.hpp"
#include "nextdumper/common/UeHardcodedNames.hpp"
#include "nextdumper/decoding/NameTextCodec.hpp"

namespace nextdumper::analysis
{
    namespace
    {
        constexpr size_t kMaxTextLength = 1024;
        constexpr size_t kMaxEntryBytes = 4096;
        constexpr uint64_t kMaxBlockBytes = 64ull * 1024 * 1024;
        constexpr size_t kMinKnownMatches = 8;
        constexpr size_t kBlock0Samples = 32;
        constexpr size_t kMaxBlockScan = 8192;
        constexpr size_t kMaxKnownWalk = 4096;

        struct EntryRead
        {
            uint16_t Header = 0;
            size_t Length = 0;
            bool Wide = false;
            std::vector<uint8_t> Text;
            size_t Size = 0;
        };

        struct SampleOutcome
        {
            size_t Tested = 0;
            size_t Valid = 0;
            size_t Narrow = 0;
            size_t Wide = 0;
            std::string Failure;
            std::string Detail;
            uintptr_t Site = 0;
        };

        struct BoundaryCandidate
        {
            int32_t Offset = -1;
            uint32_t CurrentBlock = 0;
            uint32_t ByteCursor = 0;
            int Score = 0;
            bool Standard = false;
        };

        struct WalkedEntry
        {
            uintptr_t Address = 0;
            EntryRead Entry;
            uint64_t ConsumedBefore = 0;
        };

        struct SequenceMatch
        {
            NameTextCodec Decoder;
            size_t Matched = 0;
            size_t Plausible = 0;
            size_t Walked = 0;
            std::string NamesPreview;
            bool Strong = false;
        };

        struct SnapshotRead
        {
            uintptr_t Address = 0;
            std::vector<uint8_t> Bytes;
        };

        struct SnapshotKey
        {
            uintptr_t Address = 0;
            size_t Size = 0;

            [[nodiscard]] bool operator==(const SnapshotKey &other) const = default;
        };

        struct SnapshotKeyHash
        {
            size_t operator()(const SnapshotKey &key) const
            {
                return std::hash<uintptr_t>{}(key.Address) ^ (std::hash<size_t>{}(key.Size) << 1);
            }
        };

        struct ValidationReadState
        {
            const MemoryView &Memory;
            const NameValidationOptions &Options;
            uint64_t Generation = 0;
            uint64_t Operations = 0;
            uint64_t Bytes = 0;
            uint64_t Failures = 0;
            bool BudgetExhausted = false;
            bool AddressSpaceChanged = false;
            bool SnapshotChanged = false;
            bool SnapshotReadFailed = false;

            ValidationReadState(const MemoryView &memory, const NameValidationOptions &options)
                : Memory(memory), Options(options), Generation(memory.AddressSpaceGeneration()) {}

            memory::ReadResult Read(uintptr_t address, void *buffer, size_t size, bool fresh)
            {
                if (size == 0 || buffer == nullptr || address > UINTPTR_MAX - (size - 1))
                {
                    ++Failures;
                    return {memory::ReadError::InvalidArgument, address, size, 0, 0};
                }
                if (Memory.AddressSpaceGeneration() != Generation)
                {
                    AddressSpaceChanged = true;
                    return {memory::ReadError::AddressSpaceChanged, address, size, 0, 0};
                }
                if (Operations >= Options.MaxReadOperations || Bytes > Options.MaxReadBytes ||
                    size > Options.MaxReadBytes - Bytes)
                {
                    BudgetExhausted = true;
                    return {memory::ReadError::LimitExceeded, address, size, 0, 0};
                }
                ++Operations;
                Bytes += size;
                const auto result = fresh ? Memory.ReadFreshBytes(address, buffer, size)
                                          : Memory.ReadBytes(address, buffer, size);
                if (!result.Ok())
                    ++Failures;
                if (Memory.AddressSpaceGeneration() != Generation || result.error == memory::ReadError::AddressSpaceChanged)
                    AddressSpaceChanged = true;
                if (result.error == memory::ReadError::LimitExceeded || result.error == memory::ReadError::ProbeLimit)
                    BudgetExhausted = true;
                return result;
            }
        };

        class ValidationMemoryView final : public MemoryView
        {
        public:
            explicit ValidationMemoryView(ValidationReadState &state) : state_(state) {}

            bool IsInitialized() const override { return state_.Memory.IsInitialized(); }
            bool IsReadable(uintptr_t address, size_t size) const override
            {
                return state_.Memory.IsReadable(address, size);
            }
            bool IsExecutable(uintptr_t address, size_t size) const override
            {
                return state_.Memory.IsExecutable(address, size);
            }
            std::span<const memory::MemoryRegion> Regions() const override { return state_.Memory.Regions(); }
            uint64_t AddressSpaceGeneration() const override { return state_.Memory.AddressSpaceGeneration(); }
            memory::ReadResult ReadBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, false);
            }
            memory::ReadResult ReadFreshBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, true);
            }

            void SetCapture(bool enabled) { capture_ = enabled; }
            void MarkRequiredReadFailed() { requiredReadFailed_ = true; }
            [[nodiscard]] bool RequiredReadFailed() const { return requiredReadFailed_; }
            [[nodiscard]] bool SnapshotChanged() const { return snapshotChanged_; }
            [[nodiscard]] bool Stopped() const { return state_.BudgetExhausted || state_.AddressSpaceChanged; }
            std::vector<SnapshotRead> TakeReads() { return std::move(reads_); }

            void CaptureBytes(uintptr_t address, const void *buffer, size_t size) const
            {
                if (size == 0)
                    return;
                const SnapshotKey key{address, size};
                const auto found = index_.find(key);
                if (found != index_.end())
                {
                    if (std::memcmp(reads_[found->second].Bytes.data(), buffer, size) != 0)
                        snapshotChanged_ = true;
                    return;
                }
                SnapshotRead read;
                read.Address = address;
                const auto *bytes = static_cast<const uint8_t *>(buffer);
                read.Bytes.assign(bytes, bytes + size);
                index_.emplace(key, reads_.size());
                reads_.push_back(std::move(read));
            }

        private:
            memory::ReadResult Read(uintptr_t address, void *buffer, size_t size, bool fresh) const
            {
                const auto result = state_.Read(address, buffer, size, fresh);
                if (!capture_)
                    return result;
                if (!result.Ok())
                {
                    requiredReadFailed_ = true;
                    return result;
                }
                CaptureBytes(address, buffer, size);
                return result;
            }

            ValidationReadState &state_;
            bool capture_ = true;
            mutable bool requiredReadFailed_ = false;
            mutable bool snapshotChanged_ = false;
            mutable std::vector<SnapshotRead> reads_;
            mutable std::unordered_map<SnapshotKey, size_t, SnapshotKeyHash> index_;
        };

        bool VerifySnapshot(ValidationReadState &state, const std::vector<SnapshotRead> &reads)
        {
            std::vector<uint8_t> bytes;
            for (const auto &read : reads)
            {
                bytes.resize(read.Bytes.size());
                if (!state.Read(read.Address, bytes.data(), bytes.size(), true).Ok())
                {
                    state.SnapshotReadFailed = true;
                    return false;
                }
                if (bytes != read.Bytes)
                {
                    state.SnapshotChanged = true;
                    return false;
                }
            }
            if (state.Memory.AddressSpaceGeneration() != state.Generation)
                state.AddressSpaceChanged = true;
            return !state.AddressSpaceChanged && !state.BudgetExhausted;
        }

        std::optional<uintptr_t> AddOffset(uintptr_t base, int64_t offset)
        {
            if (offset >= 0)
            {
                const uint64_t value = static_cast<uint64_t>(offset);
                if (value > UINTPTR_MAX || base > UINTPTR_MAX - static_cast<uintptr_t>(value))
                    return std::nullopt;
                return base + static_cast<uintptr_t>(value);
            }
            const uint64_t value = static_cast<uint64_t>(-(offset + 1)) + 1;
            if (value > UINTPTR_MAX || base < static_cast<uintptr_t>(value))
                return std::nullopt;
            return base - static_cast<uintptr_t>(value);
        }

        bool ReadExact(const MemoryView &memory, uintptr_t address, void *buffer, size_t size)
        {
            return size != 0 && address <= UINTPTR_MAX - (size - 1) &&
                   memory.ReadBytes(address, buffer, size).Ok();
        }

        std::string HexBytes(const std::vector<uint8_t> &bytes)
        {
            static constexpr char kDigits[] = "0123456789ABCDEF";
            const size_t count = std::min<size_t>(bytes.size(), 16);
            std::string result;
            result.reserve(count * 2 + 2);
            for (size_t index = 0; index < count; ++index)
            {
                result.push_back(kDigits[bytes[index] >> 4]);
                result.push_back(kDigits[bytes[index] & 0x0F]);
            }
            if (bytes.size() > count)
                result += "..";
            return result;
        }

        bool FieldsSane(const NamePoolFields &fields)
        {
            return fields.Complete();
        }

        bool ReadEntry(const MemoryView &memory, const NamePoolFields &fields, uintptr_t address,
                       EntryRead &out, std::string &failure, uint64_t available)
        {
            out = {};
            const uint64_t headerOffset = static_cast<uint64_t>(fields.HeaderOffset);
            if (headerOffset > available || sizeof(out.Header) > available - headerOffset)
            {
                failure = "entry-header-extent";
                return false;
            }
            const auto headerAddress = AddOffset(address, fields.HeaderOffset);
            if (!headerAddress)
            {
                failure = "entry-header-overflow";
                return false;
            }
            if (!ReadExact(memory, *headerAddress, &out.Header, sizeof(out.Header)))
            {
                failure = "entry-header-unreadable";
                return false;
            }
            out.Length = static_cast<size_t>(out.Header >> fields.LengthShift);
            out.Wide = (out.Header & fields.WideMask) != 0;
            if (out.Length > kMaxTextLength)
            {
                failure = "entry-length";
                return false;
            }
            if (out.Length == 0)
                return true;

            const size_t width = out.Wide ? sizeof(uint16_t) : sizeof(uint8_t);
            const size_t textBytes = out.Length * width;
            const size_t rawSize = static_cast<size_t>(fields.StringOffset) + textBytes;
            const size_t stride = static_cast<size_t>(fields.EntryStride);
            out.Size = (rawSize + stride - 1) / stride * stride;
            if (rawSize > kMaxEntryBytes || out.Size > available)
            {
                failure = "entry-extent";
                return false;
            }
            const auto textAddress = AddOffset(address, fields.StringOffset);
            if (!textAddress)
            {
                failure = "entry-text-overflow";
                return false;
            }
            out.Text.resize(textBytes);
            if (!ReadExact(memory, *textAddress, out.Text.data(), out.Text.size()))
            {
                failure = "entry-text-unreadable";
                return false;
            }
            return true;
        }

        bool PlausibleText(const std::vector<uint8_t> &bytes, bool wide)
        {
            if (bytes.empty())
                return false;
            if (!wide)
            {
                return std::all_of(bytes.begin(), bytes.end(), [](uint8_t value)
                                   { return value >= 0x20 && value <= 0x7E; });
            }
            std::string decoded;
            return decoding::DecodeUtf16LeToUtf8(bytes.data(), bytes.size(), decoded) &&
                   decoding::IsPrintableUtf8(decoded);
        }

        bool DecodesTo(const EntryRead &entry, const NameTextCodec &decoder,
                       std::string_view expected)
        {
            if (entry.Length == 0)
                return false;
            std::vector<uint8_t> text = entry.Text;
            if (!decoder.Apply(text.data(), text.size(), entry.Length, entry.Wide))
                return false;
            if (entry.Wide)
            {
                std::string decoded;
                return decoding::DecodeUtf16LeToUtf8(text.data(), text.size(), decoded) && decoded == expected;
            }
            return entry.Length == expected.size() && std::memcmp(text.data(), expected.data(), expected.size()) == 0;
        }

        std::optional<std::string> DecodePrintable(const EntryRead &entry, const NameTextCodec &decoder)
        {
            if (entry.Length == 0)
                return std::nullopt;
            std::vector<uint8_t> text = entry.Text;
            if (!decoder.Apply(text.data(), text.size(), entry.Length, entry.Wide))
                return std::nullopt;
            if (entry.Wide)
            {
                std::string decoded;
                if (!decoding::DecodeUtf16LeToUtf8(text.data(), text.size(), decoded) ||
                    !decoding::IsPrintableUtf8(decoded))
                    return std::nullopt;
                return decoded;
            }
            if (!std::all_of(text.begin(), text.end(), [](uint8_t value)
                             { return value >= 0x20 && value <= 0x7E; }))
                return std::nullopt;
            return std::string(text.begin(), text.end());
        }

        std::optional<SequenceMatch> MatchKnownNames(const std::vector<WalkedEntry> &entries,
                                                     std::vector<std::string> &anchor)
        {
            if (entries.empty())
                return std::nullopt;

            static const auto knownIndex = []
            {
                std::unordered_map<std::string_view, size_t> index;
                for (size_t entry = 0; entry < std::size(common::kUeHardcodedNames); ++entry)
                    index.emplace(common::kUeHardcodedNames[entry], entry);
                return index;
            }();

            std::vector<NameTextCodec> candidates;
            const auto addCandidate = [&](const NameTextCodec &decoder, std::string label)
            {
                if (!DecodesTo(entries.front().Entry, decoder, "None"))
                    return;
                candidates.push_back(decoder);
                anchor.push_back(std::move(label));
            };
            addCandidate(NameTextCodec{}, "identity");
            for (uint32_t key = 1; key <= 0xFFu; ++key)
            {
                const NameTextCodec decoder{NameTextFamily::ByteXor, static_cast<uint8_t>(key)};
                if (DecodesTo(entries.front().Entry, decoder, "None"))
                {
                    candidates.push_back(decoder);
                    anchor.push_back("byte-xor:" + std::to_string(key));
                }
            }
            addCandidate(NameTextCodec{NameTextFamily::LengthSchedule, 0}, "length-schedule");
            if (candidates.empty())
                return std::nullopt;

            const auto familyRank = [](NameTextFamily family)
            {
                switch (family)
                {
                case NameTextFamily::Identity:
                    return 0;
                case NameTextFamily::LengthSchedule:
                    return 1;
                case NameTextFamily::ByteXor:
                    return 2;
                }
                return 3;
            };

            std::optional<SequenceMatch> best;
            int bestRank = 1000;
            for (const NameTextCodec &decoder : candidates)
            {
                SequenceMatch match;
                match.Decoder = decoder;
                match.Walked = static_cast<size_t>(std::count_if(entries.begin(), entries.end(),
                                                                 [](const WalkedEntry &walked)
                                                                 { return walked.Entry.Length != 0; }));
                std::vector<uint8_t> seen(knownIndex.size(), 0);
                for (const WalkedEntry &walked : entries)
                {
                    const EntryRead &entry = walked.Entry;
                    if (entry.Length == 0)
                        continue;
                    std::vector<uint8_t> text = entry.Text;
                    if (!decoder.Apply(text.data(), text.size(), entry.Length, entry.Wide))
                        continue;
                    std::string wideText;
                    std::string_view name;
                    if (entry.Wide)
                    {
                        if (!decoding::DecodeUtf16LeToUtf8(text.data(), text.size(), wideText) ||
                            !decoding::IsPrintableUtf8(wideText))
                            continue;
                        name = wideText;
                    }
                    else
                    {
                        if (!std::all_of(text.begin(), text.end(), [](uint8_t value)
                                         { return value >= 0x20 && value <= 0x7E; }))
                            continue;
                        name = std::string_view(reinterpret_cast<const char *>(text.data()), text.size());
                    }
                    ++match.Plausible;
                    const auto found = knownIndex.find(name);
                    if (found == knownIndex.end() || seen[found->second] != 0)
                        continue;
                    seen[found->second] = 1;
                    ++match.Matched;
                    if (match.NamesPreview.size() < 200)
                    {
                        if (!match.NamesPreview.empty())
                            match.NamesPreview += ",";
                        match.NamesPreview.append(name.data(), std::min<size_t>(name.size(), 24));
                    }
                }
                match.Strong = match.Matched >= kMinKnownMatches;
                const int rank = familyRank(decoder.Family);
                if (!best || match.Matched > best->Matched ||
                    (match.Matched == best->Matched && match.Plausible > best->Plausible) ||
                    (match.Matched == best->Matched && match.Plausible == best->Plausible && rank < bestRank))
                {
                    best = std::move(match);
                    bestRank = rank;
                }
            }
            return best;
        }

        std::string DescribePrefix(const std::vector<WalkedEntry> &entries,
                                   const NameTextCodec &decoder, size_t limit)
        {
            std::string result;
            const size_t count = std::min(limit, entries.size());
            for (size_t index = 0; index < count; ++index)
            {
                const WalkedEntry &walked = entries[index];
                const EntryRead &entry = walked.Entry;
                result += "@" + std::to_string(walked.ConsumedBefore) +
                          " h=" + common::Hex(entry.Header) +
                          " len=" + std::to_string(entry.Length) +
                          " wide=" + std::to_string(entry.Wide) +
                          " raw=" + HexBytes(entry.Text) + " text=";
                const auto text = DecodePrintable(entry, decoder);
                result += text ? *text : "?";
                result += " | ";
            }
            return result;
        }

        bool SampleBlock(const MemoryView &memory, const NamePoolFields &fields, uintptr_t block,
                         uint64_t byteLimit, size_t maxEntries, const NameTextCodec &decoder,
                         SampleOutcome &out)
        {
            if (block == 0 || maxEntries == 0)
                return true;
            uintptr_t address = block;
            uint64_t consumed = 0;
            for (size_t index = 0; index < maxEntries; ++index)
            {
                if (consumed >= byteLimit)
                    break;
                EntryRead entry;
                std::string failure;
                if (!ReadEntry(memory, fields, address, entry, failure, byteLimit - consumed))
                {
                    out.Failure = "sample-read:" + failure;
                    out.Site = address;
                    return false;
                }
                // UE5.6 的编号条目长度为零且具有独立的固定尺寸，当前采样在此停止而不是误判
                if (entry.Length == 0)
                    break;
                if (entry.Size == 0 || entry.Size > byteLimit - consumed)
                {
                    out.Failure = "sample-extent";
                    out.Site = address;
                    return false;
                }
                std::vector<uint8_t> text = entry.Text;
                if (!decoder.Apply(text.data(), text.size(), entry.Length, entry.Wide))
                {
                    out.Failure = "sample-decoder";
                    out.Detail = "length=" + std::to_string(entry.Length) +
                                 " wide=" + std::to_string(entry.Wide);
                    out.Site = address;
                    return false;
                }
                if (!PlausibleText(text, entry.Wide))
                {
                    out.Failure = "sample-text";
                    out.Detail = "raw=" + HexBytes(entry.Text) + " decoded=" + HexBytes(text);
                    out.Site = address;
                    return false;
                }
                ++out.Tested;
                ++out.Valid;
                if (entry.Wide)
                    ++out.Wide;
                else
                    ++out.Narrow;
                consumed += entry.Size;
                const auto next = AddOffset(address, static_cast<int64_t>(entry.Size));
                if (!next)
                {
                    out.Failure = "sample-overflow";
                    out.Site = address;
                    return false;
                }
                address = *next;
            }
            return true;
        }

        bool ReadBlockPointer(const MemoryView &memory, uintptr_t blocksAddress, uint64_t index,
                              uintptr_t &out)
        {
            if (index > static_cast<uint64_t>(INT64_MAX) / sizeof(uintptr_t))
                return false;
            const auto slot = AddOffset(blocksAddress, static_cast<int64_t>(index * sizeof(uintptr_t)));
            return slot && ReadExact(memory, *slot, &out, sizeof(out)) && out != 0 &&
                   memory.IsReadable(out, sizeof(uint16_t));
        }

        std::string DumpWords(const MemoryView &memory, uintptr_t root, int32_t limit)
        {
            std::string result;
            for (int32_t offset = 0; offset + 8 <= limit; offset += 8)
            {
                uint64_t value = 0;
                const auto address = AddOffset(root, offset);
                result += " +" + std::to_string(offset) + "=";
                if (address && ReadExact(memory, *address, &value, sizeof(value)))
                    result += common::Hex(value);
                else
                    result += "unreadable";
            }
            return result;
        }

        std::optional<BoundaryCandidate> DiscoverBoundary(const ValidationMemoryView &memory, uintptr_t root,
                                                          uintptr_t blocksAddress,
                                                          const NamePoolFields &fields,
                                                          uint64_t blockSize, uint64_t maxBlocks,
                                                          uint64_t reservedBytes,
                                                          const NameTextCodec &decoder)
        {
            const int32_t standardOffset = fields.BlocksOffset - 8;
            const uint32_t stride = static_cast<uint32_t>(fields.EntryStride);
            std::vector<BoundaryCandidate> best;
            int bestScore = -1;
            const auto consider = [&](int32_t offset, uint32_t current, uint32_t cursor) -> bool
            {
                if (current >= maxBlocks || cursor > blockSize || cursor % stride != 0)
                    return false;
                // 预留块不扩展发布边界；首块的发布字节数必须覆盖已读取前缀
                if (current == 0 && reservedBytes > cursor)
                    return false;
                uintptr_t currentBlock = 0;
                if (!ReadBlockPointer(memory, blocksAddress, current, currentBlock))
                    return false;
                EntryRead entry;
                std::string failure;
                if (cursor != 0 && !ReadEntry(memory, fields, currentBlock, entry, failure, cursor))
                    return false;
                if (entry.Length != 0)
                {
                    std::vector<uint8_t> text = entry.Text;
                    if (!decoder.Apply(text.data(), text.size(), entry.Length, entry.Wide) || !PlausibleText(text, entry.Wide))
                        return false;
                }

                int score = entry.Length > 0 ? 3 : 2;
                if (offset == standardOffset)
                    score += 2;
                if (current > 0)
                    score += 2;
                if (score > bestScore)
                {
                    bestScore = score;
                    best.clear();
                }
                if (score == bestScore)
                    best.push_back({offset, current, cursor, score, offset == standardOffset});
                return true;
            };
            const auto tryOffset = [&](int32_t offset) -> bool
            {
                const auto address = AddOffset(root, offset);
                std::array<uint32_t, 2> pair{};
                if (!address || !ReadExact(memory, *address, pair.data(), sizeof(pair)))
                    return false;
                return consider(offset, pair[0], pair[1]);
            };

            // 标准位置优先，保持 clean/profile 的快速路径
            if (tryOffset(standardOffset))
            {
                for (const BoundaryCandidate &candidate : best)
                {
                    if (candidate.Standard)
                        return candidate;
                }
            }

            // 商业构建可能把边界移到根对象前后；先扫根前 4KB，再扫 Blocks 数组及尾部
            for (int32_t offset = -0x1000; offset <= -4; offset += 4)
            {
                if (memory.Stopped())
                    return std::nullopt;
                tryOffset(offset);
            }
            const int64_t windowEnd = std::min<int64_t>(
                static_cast<int64_t>(fields.BlocksOffset) +
                    static_cast<int64_t>(maxBlocks) * static_cast<int64_t>(sizeof(uintptr_t)) + 64,
                int64_t{1} << 20);
            for (int32_t offset = 0; static_cast<int64_t>(offset) <= windowEnd; offset += 4)
            {
                if (memory.Stopped())
                    return std::nullopt;
                tryOffset(offset);
            }

            if (best.empty())
                return std::nullopt;
            for (const BoundaryCandidate &candidate : best)
            {
                if (candidate.Standard)
                    return candidate;
            }
            return best.size() == 1 ? std::optional<BoundaryCandidate>(best.front()) : std::nullopt;
        }

        void Fail(NameValidation &validation, std::string code, std::string detail = {})
        {
            validation.Failure = std::move(code);
            validation.FailureDetail = std::move(detail);
        }

        bool ValidatePoolAt(ValidationMemoryView &memory, const NameStoreContract &contract, uintptr_t root,
                            const NameValidationOptions &options, NameValidation &validation)
        {
            const NamePoolFields &fields = contract.NamePool;
            validation.Root = root;
            if (!FieldsSane(fields))
            {
                Fail(validation, "layout-fields-invalid");
                return false;
            }
            const auto blocksAddress = AddOffset(root, fields.BlocksOffset);
            if (!blocksAddress)
            {
                Fail(validation, "blocks-table-overflow");
                return false;
            }
            validation.BlocksAddress = *blocksAddress;
            uintptr_t block0 = 0;
            if (!ReadExact(memory, *blocksAddress, &block0, sizeof(block0)) || block0 == 0 ||
                !memory.IsReadable(block0, sizeof(uint16_t)))
            {
                Fail(validation, "block0-unreadable");
                return false;
            }
            validation.Block0 = block0;
            validation.RootUsable = true;

            const uint64_t blockSize = (uint64_t{1} << fields.BlocksBit) * static_cast<uint64_t>(fields.EntryStride);
            const uint64_t maxBlocks = uint64_t{1} << (31 - fields.BlocksBit);
            if (blockSize == 0 || blockSize > kMaxBlockBytes)
            {
                Fail(validation, "block-size-inconsistent", "block_size=" + std::to_string(blockSize));
                return false;
            }
            validation.BlockSize = static_cast<uint32_t>(blockSize);
            validation.LayoutConsistent = true;
            if (options.MaxSampledBlocks == 0 || options.SamplesPerBlock == 0)
            {
                Fail(validation, "sample-budget-empty");
                return false;
            }

            uint64_t prefixLimit = blockSize;
            memory.SetCapture(false);
            const auto standardBoundary = AddOffset(root, static_cast<int64_t>(fields.BlocksOffset) - 8);
            std::array<uint32_t, 2> initialBoundary{};
            if (standardBoundary && memory.ReadFreshBytes(*standardBoundary, initialBoundary.data(), sizeof(initialBoundary)).Ok() &&
                initialBoundary[0] == 0 && initialBoundary[1] > 0 && initialBoundary[1] <= blockSize &&
                initialBoundary[1] % static_cast<uint32_t>(fields.EntryStride) == 0)
                prefixLimit = initialBoundary[1];

            std::vector<WalkedEntry> walked;
            uintptr_t prefixAddress = block0;
            uintptr_t entryAddress = block0;
            uint64_t consumed = 0;
            // 最小已知名前缀用于恢复解码器；边界确认后再把这些字节纳入必需证据。
            for (size_t index = 0; index < kMinKnownMatches && consumed < prefixLimit; ++index)
            {
                EntryRead entry;
                std::string failure;
                if (!ReadEntry(memory, fields, prefixAddress, entry, failure, prefixLimit - consumed))
                {
                    if (failure == "entry-header-unreadable" || failure == "entry-text-unreadable")
                        memory.MarkRequiredReadFailed();
                    Fail(validation, "known-prefix:" + failure);
                    return false;
                }
                if (entry.Length == 0)
                    break;
                if (entry.Size == 0 || entry.Size > prefixLimit - consumed)
                {
                    Fail(validation, "known-prefix-extent");
                    return false;
                }
                if (index == 0)
                    validation.FirstEntryHex = HexBytes(entry.Text);
                WalkedEntry item;
                item.Address = prefixAddress;
                item.Entry = std::move(entry);
                item.ConsumedBefore = consumed;
                const size_t size = item.Entry.Size;
                walked.push_back(std::move(item));
                consumed += size;
                const auto next = AddOffset(prefixAddress, static_cast<int64_t>(size));
                if (!next)
                {
                    Fail(validation, "known-prefix-overflow");
                    return false;
                }
                prefixAddress = *next;
            }
            if (walked.empty())
            {
                Fail(validation, "known-prefix-unreadable");
                return false;
            }

            std::vector<std::string> anchor;
            const std::optional<SequenceMatch> match = MatchKnownNames(walked, anchor);
            if (!match || !match->Strong)
            {
                std::string detail = "anchor=";
                if (anchor.empty())
                    detail += "(none)";
                for (size_t index = 0; index < anchor.size(); ++index)
                {
                    if (index != 0)
                        detail += ",";
                    detail += anchor[index];
                }
                if (match)
                {
                    detail += " family=" + std::string(NameTextFamilyName(match->Decoder.Family)) +
                              " matched=" + std::to_string(match->Matched) +
                              " plausible=" + std::to_string(match->Plausible) + "/" +
                              std::to_string(match->Walked) +
                              " names=" + match->NamesPreview;
                }
                detail += " prefix=" +
                          DescribePrefix(walked, match ? match->Decoder : NameTextCodec{}, 6);
                if (!match || match->Decoder.Family != NameTextFamily::LengthSchedule)
                    detail += " schedule_prefix=" +
                              DescribePrefix(walked, NameTextCodec{NameTextFamily::LengthSchedule, 0}, 6);
                Fail(validation, "known-names", std::move(detail));
                return false;
            }
            if (match->Walked != 0 && match->Plausible * 4 < match->Walked * 3)
            {
                Fail(validation, "known-plausible-ratio",
                     "plausible=" + std::to_string(match->Plausible) + "/" +
                         std::to_string(match->Walked) +
                         " names=" + match->NamesPreview);
                return false;
            }
            validation.Decoder = match->Decoder;
            validation.KnownMatched = match->Matched;
            validation.KnownPlausible = match->Plausible;
            validation.KnownWalked = match->Walked;
            validation.KnownNamesPreview = match->NamesPreview;
            const NameTextCodec &decoder = *validation.Decoder;
            entryAddress = prefixAddress;

            memory.SetCapture(false);
            const std::optional<BoundaryCandidate> boundary =
                DiscoverBoundary(memory, root, *blocksAddress, fields, blockSize, maxBlocks,
                                 consumed, decoder);
            memory.SetCapture(true);
            for (const WalkedEntry &walk : walked)
            {
                const auto header = AddOffset(walk.Address, fields.HeaderOffset);
                const auto text = AddOffset(walk.Address, fields.StringOffset);
                if (!header || !text)
                {
                    Fail(validation, "known-prefix-overflow");
                    return false;
                }
                memory.CaptureBytes(*header, &walk.Entry.Header, sizeof(walk.Entry.Header));
                memory.CaptureBytes(*text, walk.Entry.Text.data(), walk.Entry.Text.size());
            }

            SampleOutcome block0Samples;
            if (boundary)
            {
                const auto boundaryAddress = AddOffset(root, boundary->Offset);
                std::array<uint32_t, 2> observed{};
                if (!boundaryAddress || !memory.ReadFreshBytes(*boundaryAddress, observed.data(), sizeof(observed)).Ok())
                {
                    Fail(validation, "publication-boundary-unreadable");
                    return false;
                }
                if (observed[0] != boundary->CurrentBlock || observed[1] != boundary->ByteCursor)
                {
                    validation.SnapshotChanged = true;
                    Fail(validation, "publication-boundary-changed");
                    return false;
                }
                const uint64_t publishedBlocks = static_cast<uint64_t>(observed[0]) + 1;
                if (publishedBlocks > options.MaxPublishedBlocks)
                {
                    validation.ResourceLimitReached = true;
                    Fail(validation, "published-block-limit", "blocks=" + std::to_string(publishedBlocks));
                    return false;
                }
                for (uint64_t block = 0; block < publishedBlocks; ++block)
                {
                    uintptr_t pointer = 0;
                    if (!ReadBlockPointer(memory, *blocksAddress, block, pointer))
                    {
                        Fail(validation, "published-block-unreadable", "block=" + std::to_string(block));
                        return false;
                    }
                    if (block == 0 && pointer != block0)
                    {
                        validation.SnapshotChanged = true;
                        Fail(validation, "block0-changed");
                        return false;
                    }
                    ++validation.AllocatedBlocks;
                }
                validation.BoundaryReadable = true;
                validation.CurrentBlock = boundary->CurrentBlock;
                validation.ByteCursor = boundary->ByteCursor;
                validation.CurrentBlockOffset = boundary->Offset;
                validation.ByteCursorOffset = boundary->Offset + 4;
                validation.BoundaryDetail = boundary->Standard ? "standard" : "extended";
                if (validation.CurrentBlock == 0 && validation.ByteCursor < consumed)
                {
                    Fail(validation, "publication-boundary-behind-reserved",
                         "cursor=" + std::to_string(validation.ByteCursor) +
                             " reserved_bytes=" + std::to_string(consumed));
                    return false;
                }

                const uint64_t block0Limit = validation.CurrentBlock == 0
                                                 ? validation.ByteCursor - consumed
                                                 : blockSize - consumed;
                if (!SampleBlock(memory, fields, entryAddress, block0Limit, kBlock0Samples, decoder, block0Samples))
                {
                    Fail(validation, block0Samples.Failure,
                         "block=0 site=" + common::Hex(block0Samples.Site) +
                             (block0Samples.Detail.empty() ? "" : " " + block0Samples.Detail));
                    return false;
                }

                std::vector<uint32_t> blocks;
                const size_t cap = std::min(options.MaxSampledBlocks, kMaxBlockScan);
                if (validation.CurrentBlock <= cap)
                {
                    for (uint32_t block = 1; block <= validation.CurrentBlock; ++block)
                        blocks.push_back(block);
                }
                else
                {
                    for (size_t block = 1; block < cap; ++block)
                        blocks.push_back(static_cast<uint32_t>(block));
                    if (blocks.empty() || blocks.back() != validation.CurrentBlock)
                        blocks.push_back(validation.CurrentBlock);
                }
                for (const uint32_t block : blocks)
                {
                    uintptr_t blockPointer = 0;
                    if (!ReadBlockPointer(memory, *blocksAddress, block, blockPointer))
                    {
                        Fail(validation, "block-pointer-unreadable", "block=" + std::to_string(block));
                        return false;
                    }
                    const uint64_t limit = block == validation.CurrentBlock ? validation.ByteCursor : blockSize;
                    SampleOutcome samples;
                    if (!SampleBlock(memory, fields, blockPointer, limit,
                                     std::max<size_t>(1, options.SamplesPerBlock), decoder, samples))
                    {
                        Fail(validation, samples.Failure,
                             "block=" + std::to_string(block) + " site=" + common::Hex(samples.Site) +
                                 (samples.Detail.empty() ? "" : " " + samples.Detail));
                        return false;
                    }
                    validation.HighBlockSamples += samples.Tested;
                    validation.HighBlockValid += samples.Valid;
                    validation.NarrowSamples += samples.Narrow;
                    validation.WideSamples += samples.Wide;
                }
            }
            else
            {
                // 无发布边界时不读取额外块，避免把未初始化条目误判为布局失败
                memory.SetCapture(false);
                validation.BoundaryDetail = "unavailable" + DumpWords(memory, root, fields.BlocksOffset);
                const auto dumpTail = [&](uint64_t slots, const char *label)
                {
                    const int64_t offset = static_cast<int64_t>(fields.BlocksOffset) +
                                           static_cast<int64_t>(slots) *
                                               static_cast<int64_t>(sizeof(uintptr_t));
                    const auto address = AddOffset(root, offset);
                    if (address)
                        validation.BoundaryDetail += std::string(" ") + label + "=" +
                                                     DumpWords(memory, *address, 64);
                };
                // 标准池的尾部位置与索引域上界仅作诊断
                dumpTail(std::min<uint64_t>(maxBlocks, 8192), "tail8k");
                if (maxBlocks > 8192)
                    dumpTail(maxBlocks, "tailmax");
                memory.SetCapture(true);
            }
            validation.Block0Samples = block0Samples.Tested;
            validation.Block0Valid = block0Samples.Valid;
            validation.NarrowSamples += block0Samples.Narrow;
            validation.WideSamples += block0Samples.Wide;

            const bool highBlockPublished = validation.BoundaryReadable &&
                                            (validation.CurrentBlock > 1 ||
                                             (validation.CurrentBlock == 1 && validation.ByteCursor != 0));
            if (validation.HighBlockSamples != validation.HighBlockValid ||
                validation.Block0Samples != validation.Block0Valid ||
                (highBlockPublished && validation.HighBlockSamples == 0))
            {
                Fail(validation, "sample-consistency");
                return false;
            }
            bool narrowPrefixValidated = false;
            bool wideMaskUniquelyAnchoredByNarrowPrefix = false;
            if (!options.PoolNarrowPrefixWitnesses.empty())
            {
                if (options.PoolNarrowPrefixWitnesses.size() < kNamePoolNarrowPrefixWitnessCount || validation.Block0 == 0)
                {
                    Fail(validation, "narrow-prefix-witness-shape");
                    return false;
                }
                std::set<uint64_t> prefixOffsets;
                std::set<std::string> prefixNames;
                bool prefixValid = true;
                uint64_t expectedPrefixOffset = 0;
                const uint64_t block0Limit = validation.CurrentBlock == 0 ? validation.ByteCursor : blockSize;
                for (const NamePoolNarrowPrefixWitness &prefix : options.PoolNarrowPrefixWitnesses)
                {
                    if (prefix.EntryOffset != expectedPrefixOffset ||
                        prefix.EntryOffset % static_cast<uint32_t>(fields.EntryStride) != 0 ||
                        prefix.EntryOffset >= block0Limit || prefix.Text.empty() ||
                        std::find(std::begin(common::kUeHardcodedNames), std::end(common::kUeHardcodedNames),
                                  std::string_view(prefix.Text)) == std::end(common::kUeHardcodedNames) ||
                        !prefixOffsets.insert(prefix.EntryOffset).second || !prefixNames.insert(prefix.Text).second)
                    {
                        prefixValid = false;
                        break;
                    }
                    const auto entryAddress = AddOffset(validation.Block0, static_cast<int64_t>(prefix.EntryOffset));
                    EntryRead entry;
                    std::string failure;
                    if (!entryAddress ||
                        !ReadEntry(memory, fields, *entryAddress, entry, failure, block0Limit - prefix.EntryOffset) ||
                        entry.Header != prefix.Header || entry.Wide || !DecodesTo(entry, decoder, prefix.Text))
                    {
                        prefixValid = false;
                        break;
                    }
                    const auto headerAddress = AddOffset(*entryAddress, fields.HeaderOffset);
                    const auto textAddress = AddOffset(*entryAddress, fields.StringOffset);
                    uint16_t freshHeader = 0;
                    std::vector<uint8_t> freshText(entry.Text.size());
                    if (!headerAddress || !textAddress ||
                        !memory.ReadFreshBytes(*headerAddress, &freshHeader, sizeof(freshHeader)).Ok() ||
                        !memory.ReadFreshBytes(*textAddress, freshText.data(), freshText.size()).Ok() ||
                        freshHeader != prefix.Header || (freshHeader & fields.WideMask) != 0 ||
                        freshText != entry.Text)
                    {
                        prefixValid = false;
                        break;
                    }
                    entry.Header = freshHeader;
                    entry.Text = std::move(freshText);
                    if (!DecodesTo(entry, decoder, prefix.Text))
                    {
                        prefixValid = false;
                        break;
                    }
                    const uint64_t rawSize = static_cast<uint64_t>(fields.StringOffset) + prefix.Text.size();
                    const uint64_t strideBytes = static_cast<uint64_t>(fields.EntryStride);
                    expectedPrefixOffset += (rawSize + strideBytes - 1) / strideBytes * strideBytes;
                }
                if (!prefixValid || prefixNames.size() < kNamePoolNarrowPrefixWitnessCount ||
                    !prefixNames.contains("None"))
                {
                    Fail(validation, "narrow-prefix-witness-mismatch");
                    return false;
                }
                size_t compatibleWideMasks = 0;
                bool candidateWideMaskCompatible = false;
                for (int32_t bit = 0; bit < fields.LengthShift; ++bit)
                {
                    const uint16_t wideMask = static_cast<uint16_t>(uint16_t{1} << bit);
                    const bool compatible = std::all_of(
                        options.PoolNarrowPrefixWitnesses.begin(), options.PoolNarrowPrefixWitnesses.end(),
                        [&](const NamePoolNarrowPrefixWitness &prefix)
                        { return (prefix.Header & wideMask) == 0; });
                    if (compatible)
                    {
                        ++compatibleWideMasks;
                        candidateWideMaskCompatible = candidateWideMaskCompatible || wideMask == fields.WideMask;
                    }
                }
                wideMaskUniquelyAnchoredByNarrowPrefix = compatibleWideMasks == 1 && candidateWideMaskCompatible;
                narrowPrefixValidated = true;
            }
            const auto trustedFunctionRange = [&](const EvidenceStep &entry, uintptr_t address)
            {
                if (entry.Kind != EvidenceKind::FunctionEntryWitness || entry.Site == 0 || entry.Value < 2 ||
                    address < entry.Site)
                    return false;
                const auto mode = std::find_if(contract.Evidence.begin(), contract.Evidence.end(),
                                               [&](const EvidenceStep &step)
                                               {
                                                   return step.Kind == EvidenceKind::CodeModeWitness &&
                                                          step.Site == entry.Site && step.Value >= 1 && step.Value <= 3;
                                               });
                const auto bound = std::find_if(contract.Evidence.begin(), contract.Evidence.end(),
                                                [&](const EvidenceStep &step)
                                                {
                                                    return step.Kind == EvidenceKind::CodeScanBoundWitness &&
                                                           step.Site == entry.Site && step.Value > entry.Site;
                                                });
                return mode != contract.Evidence.end() && bound != contract.Evidence.end() &&
                       address < bound->Value;
            };
            const auto trustedCallArgument = [&](const EvidenceStep &calleeEntry)
            {
                for (const EvidenceStep &call : contract.Evidence)
                {
                    if (call.Kind != EvidenceKind::DirectCallWitness || call.Site == 0 ||
                        call.Value != calleeEntry.Site || !trustedFunctionRange(calleeEntry, call.Value))
                        continue;
                    const auto argument = std::find_if(contract.Evidence.begin(), contract.Evidence.end(),
                                                       [&](const EvidenceStep &step)
                                                       {
                                                           return step.Kind == EvidenceKind::CallArgument &&
                                                                  step.Site == call.Site && step.Value != 0;
                                                       });
                    if (argument == contract.Evidence.end())
                        continue;
                    const auto callerEntry = std::find_if(
                        contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &entry)
                        { return entry.Kind == EvidenceKind::FunctionEntryWitness && entry.Site != calleeEntry.Site &&
                                 trustedFunctionRange(entry, call.Site) && trustedFunctionRange(entry, argument->Value); });
                    if (callerEntry == contract.Evidence.end())
                        continue;
                    const bool entryLoad = std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                                       [&](const EvidenceStep &step)
                                                       {
                                                           return step.Kind == EvidenceKind::EntryLoad &&
                                                                  step.Site == argument->Value;
                                                       });
                    if (entryLoad)
                        return true;
                }
                return false;
            };
            const auto trustedCodeWidthWitness = [&](const EvidenceStep &widthTest)
            {
                if (widthTest.Kind != EvidenceKind::WidthTest || widthTest.Site == 0 ||
                    widthTest.Value != fields.WideMask)
                    return false;
                const bool hasDirectCall = std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                                       [](const EvidenceStep &step)
                                                       { return step.Kind == EvidenceKind::DirectCallWitness; });
                for (const EvidenceStep &entry : contract.Evidence)
                {
                    if (!trustedFunctionRange(entry, widthTest.Site))
                        continue;
                    if (hasDirectCall && !trustedCallArgument(entry))
                        continue;
                    const auto header = std::find_if(contract.Evidence.begin(), contract.Evidence.end(),
                                                     [&](const EvidenceStep &step)
                                                     {
                                                         return step.Kind == EvidenceKind::HeaderLoad &&
                                                                step.Value ==
                                                                    static_cast<uint64_t>(fields.HeaderOffset) &&
                                                                step.Site >= entry.Site && step.Site <= widthTest.Site &&
                                                                trustedFunctionRange(entry, step.Site);
                                                     });
                    if (header == contract.Evidence.end())
                        continue;
                    const bool headerLengthShift = std::any_of(
                        contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &step)
                        { return step.Kind == EvidenceKind::HeaderLengthShiftWitness &&
                                 step.Site != 0 && step.Value == header->Site &&
                                 trustedFunctionRange(entry, step.Site) &&
                                 std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                             [&](const EvidenceStep &shift)
                                             {
                                                 return shift.Kind == EvidenceKind::Shift &&
                                                        shift.Site == step.Site &&
                                                        shift.Value == static_cast<uint64_t>(fields.LengthShift);
                                             }); });
                    if (headerLengthShift)
                        return true;
                }
                return false;
            };
            const bool codeDataTableWitness = std::any_of(
                contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &tableWitness)
                {
                    if (tableWitness.Kind != EvidenceKind::CodeDataTableWitness || tableWitness.Site == 0 ||
                        tableWitness.Site != validation.BlocksAddress || tableWitness.Value != validation.Block0)
                        return false;
                    const bool dataTableMatches = std::any_of(
                        contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &dataTable)
                        {
                            return dataTable.Kind == EvidenceKind::DataTable && dataTable.Site == tableWitness.Site &&
                                   dataTable.Value == tableWitness.Value;
                        });
                    if (!dataTableMatches)
                        return false;
                    for (const EvidenceStep &root : contract.Evidence)
                    {
                        if (root.Kind != EvidenceKind::GlobalBase || root.Site == 0 || root.Value == 0 ||
                            root.Value > UINTPTR_MAX)
                            continue;
                        for (const EvidenceStep &tableLoad : contract.Evidence)
                        {
                            if (tableLoad.Kind != EvidenceKind::TableLoad || tableLoad.Site == 0 ||
                                tableLoad.Value > static_cast<uint64_t>(INT32_MAX))
                                continue;
                            const auto derivedTable = AddOffset(static_cast<uintptr_t>(root.Value),
                                                                static_cast<int64_t>(tableLoad.Value));
                            if (!derivedTable || *derivedTable != tableWitness.Site)
                                continue;
                            const bool sameTrustedFunction = std::any_of(
                                contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &entry)
                                {
                                    return entry.Kind == EvidenceKind::FunctionEntryWitness &&
                                           trustedFunctionRange(entry, root.Site) &&
                                           trustedFunctionRange(entry, tableLoad.Site);
                                });
                            if (sameTrustedFunction)
                                return true;
                        }
                    }
                    return false; });
            const bool codeDataTableShapeWitness = std::any_of(
                contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &tableWitness)
                {
                    if (tableWitness.Kind != EvidenceKind::CodeDataTableShapeWitness || tableWitness.Site == 0 ||
                        tableWitness.Site != validation.BlocksAddress || tableWitness.Value != validation.Block0)
                        return false;
                    return std::any_of(contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &dataTable)
                                      {
                                          return dataTable.Kind == EvidenceKind::DataTable &&
                                                 dataTable.Site == tableWitness.Site &&
                                                 dataTable.Value == tableWitness.Value;
                                      }); });
            const bool codeWidthSemantics = std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                                        trustedCodeWidthWitness);
            const bool indexOnlyCodeWidthCandidate = codeDataTableShapeWitness && codeWidthSemantics &&
                                                     narrowPrefixValidated && wideMaskUniquelyAnchoredByNarrowPrefix &&
                                                     fields.LengthShift > 1 &&
                                                     options.PoolNarrowPrefixWitnesses.size() >=
                                                         kNamePoolNarrowPrefixWitnessCount &&
                                                     validation.Block0 != 0;
            std::set<uintptr_t> objectNameWitnessSites;
            std::set<uintptr_t> wideNameEntryWitnessSites;
            for (const EvidenceStep &step : contract.Evidence)
            {
                if (step.Site == 0)
                    continue;
                if (step.Kind == EvidenceKind::ObjectNameIndexWitness)
                    objectNameWitnessSites.insert(step.Site);
                else if (step.Kind == EvidenceKind::NameWidthDataWitness && step.Value == fields.WideMask)
                    wideNameEntryWitnessSites.insert(step.Site);
            }
            bool objectNameIndexWitnessValidated = false;
            bool objectNameWidthWitness = false;
            if (!options.PoolObjectWitnesses.empty())
            {
                const size_t minimumResolved = static_cast<size_t>(options.PoolObjectsTested);
                const size_t minimumUnique = std::min<size_t>(
                    8, std::max<size_t>(4, static_cast<size_t>(options.PoolObjectsTested) / 4));
                std::set<uintptr_t> mappedWideEntries;
                std::set<uintptr_t> mappedNarrowEntries;
                std::set<uintptr_t> objectNames;
                std::set<uintptr_t> blocks;
                std::set<std::string> uniqueNames;
                std::set<std::string> knownNames;
                size_t indexAliases = 0;
                bool witnessesValid = validation.BoundaryReadable && options.PoolObjectsTested != 0 &&
                                      options.PoolUObjectNameOffset >= 0 &&
                                      options.PoolInternalIndexOffset >= 0 &&
                                      options.PoolObjectWitnesses.size() == minimumResolved &&
                                      objectNameWitnessSites.size() == options.PoolObjectWitnesses.size();
                for (const NamePoolObjectWitness &sample : options.PoolObjectWitnesses)
                {
                    const auto expectedNameAddress = AddOffset(sample.Object, options.PoolUObjectNameOffset);
                    const auto indexAddress = AddOffset(sample.Object, options.PoolInternalIndexOffset);
                    uintptr_t object = 0;
                    int32_t objectIndex = -1;
                    int32_t rawIndex = -1;
                    if (!sample.Object || !sample.Item || !expectedNameAddress || !indexAddress ||
                        *expectedNameAddress != sample.NameAddress || sample.InternalIndexOffset != options.PoolInternalIndexOffset ||
                        sample.ObjectIndex < 0 || sample.RawNameIndex < 0 ||
                        !memory.ReadFreshBytes(sample.Item, &object, sizeof(object)).Ok() || object != sample.Object ||
                        !memory.ReadFreshBytes(*indexAddress, &objectIndex, sizeof(objectIndex)).Ok() ||
                        objectIndex != sample.ObjectIndex ||
                        !memory.ReadFreshBytes(sample.NameAddress, &rawIndex, sizeof(rawIndex)).Ok() ||
                        rawIndex != sample.RawNameIndex ||
                        !objectNameWitnessSites.contains(sample.NameAddress))
                    {
                        witnessesValid = false;
                        break;
                    }
                    const auto indexEvidence = std::find_if(contract.Evidence.begin(), contract.Evidence.end(),
                                                            [&](const EvidenceStep &step)
                                                            { return step.Kind == EvidenceKind::ObjectNameIndexWitness &&
                                                                     step.Site == sample.NameAddress &&
                                                                     step.Value == static_cast<uint32_t>(sample.RawNameIndex); });
                    if (indexEvidence == contract.Evidence.end())
                    {
                        witnessesValid = false;
                        break;
                    }
                    const uint32_t id = static_cast<uint32_t>(rawIndex);
                    const uint32_t blockIndex = id >> fields.BlocksBit;
                    const uint32_t within = id & ((uint32_t{1} << fields.BlocksBit) - 1u);
                    if (blockIndex != sample.Block)
                    {
                        witnessesValid = false;
                        break;
                    }
                    const uint64_t offset = static_cast<uint64_t>(within) * fields.EntryStride;
                    const uint64_t limit = blockIndex == validation.CurrentBlock ? validation.ByteCursor : blockSize;
                    uintptr_t block = 0;
                    const auto blockSlot = AddOffset(*blocksAddress,
                                                     static_cast<int64_t>(blockIndex) * sizeof(uintptr_t));
                    if (blockIndex > validation.CurrentBlock || blockIndex >= validation.AllocatedBlocks ||
                        offset >= limit || !blockSlot ||
                        !memory.ReadFreshBytes(*blockSlot, &block, sizeof(block)).Ok() || block == 0 ||
                        (blockIndex == 0 && block != validation.Block0))
                    {
                        witnessesValid = false;
                        break;
                    }
                    const auto entryAddressValue = AddOffset(block, static_cast<int64_t>(offset));
                    EntryRead entry;
                    std::string failure;
                    if (!entryAddressValue || !ReadEntry(memory, fields, *entryAddressValue, entry, failure, limit - offset) ||
                        *entryAddressValue != sample.Entry || entry.Wide != sample.Wide)
                    {
                        witnessesValid = false;
                        break;
                    }
                    const auto decoded = DecodePrintable(entry, decoder);
                    if (!decoded || *decoded != sample.Text)
                    {
                        witnessesValid = false;
                        break;
                    }
                    objectNames.insert(sample.NameAddress);
                    indexAliases += sample.RawNameIndex == sample.ObjectIndex ? 1u : 0u;
                    blocks.insert(blockIndex);
                    uniqueNames.insert(*decoded);
                    if (entry.Wide)
                    {
                        if (!wideNameEntryWitnessSites.contains(*entryAddressValue))
                        {
                            witnessesValid = false;
                            break;
                        }
                        mappedWideEntries.insert(*entryAddressValue);
                    }
                    else if (wideNameEntryWitnessSites.contains(*entryAddressValue))
                    {
                        witnessesValid = false;
                        break;
                    }
                    else
                        mappedNarrowEntries.insert(*entryAddressValue);
                    if (std::find(std::begin(common::kUeHardcodedNames), std::end(common::kUeHardcodedNames),
                                  std::string_view(*decoded)) != std::end(common::kUeHardcodedNames))
                        knownNames.insert(*decoded);
                }
                const bool objectCoverageValid = objectNames.size() >= minimumResolved &&
                                                 uniqueNames.size() >= minimumUnique && blocks.size() >= 2 &&
                                                 mappedNarrowEntries.size() >= 2 &&
                                                 (knownNames.size() >= 2 ||
                                                  (wideMaskUniquelyAnchoredByNarrowPrefix && narrowPrefixValidated)) &&
                                                 indexAliases * 10 < objectNames.size() * 9;
                const bool mixedWidthValid = mappedWideEntries.size() >= 2 &&
                                             wideNameEntryWitnessSites.size() == mappedWideEntries.size() &&
                                             std::all_of(wideNameEntryWitnessSites.begin(), wideNameEntryWitnessSites.end(),
                                                         [&](uintptr_t entry)
                                                         { return mappedWideEntries.contains(entry); });
                const bool indexOnlyValid = indexOnlyCodeWidthCandidate && mappedWideEntries.empty() &&
                                            wideNameEntryWitnessSites.empty();
                witnessesValid = witnessesValid && objectCoverageValid && (mixedWidthValid || indexOnlyValid);
                if (!witnessesValid)
                {
                    Fail(validation, "object-name-witness-invalid-or-unmapped");
                    return false;
                }
                objectNameIndexWitnessValidated = true;
                objectNameWidthWitness = mixedWidthValid;
            }
            const bool codeWidthWitness = (codeDataTableWitness && codeWidthSemantics) ||
                                          (indexOnlyCodeWidthCandidate && objectNameIndexWitnessValidated);
            if ((validation.NarrowSamples == 0 && !objectNameWidthWitness) ||
                (validation.WideSamples == 0 && !codeWidthWitness && !objectNameWidthWitness))
            {
                Fail(validation, "name-width-evidence-incomplete",
                     "narrow_samples=" + std::to_string(validation.NarrowSamples) +
                         " wide_samples=" + std::to_string(validation.WideSamples) +
                         " code_width_witness=" + std::to_string(codeWidthWitness) +
                         " code_data_table_shape_only=" + std::to_string(codeDataTableShapeWitness) +
                         " object_name_index_witness=" + std::to_string(objectNameIndexWitnessValidated) +
                         " object_name_width_witness=" + std::to_string(objectNameWidthWitness));
                return false;
            }
            validation.DecoderValidated = true;
            return true;
        }

        bool ReadArrayBytes(const MemoryView &memory, uintptr_t base, uint64_t offset, void *buffer, size_t size)
        {
            if (size == 0 || offset > std::min<uint64_t>(UINTPTR_MAX, INT64_MAX))
                return false;
            const auto address = AddOffset(base, static_cast<int64_t>(offset));
            return address && *address <= UINTPTR_MAX - (size - 1) && ReadExact(memory, *address, buffer, size);
        }

        bool ArrayChunkReadable(const MemoryView &memory, uintptr_t chunk, size_t stride)
        {
            return chunk != 0 && stride != 0 && chunk <= UINTPTR_MAX - (stride - 1) &&
                   memory.IsReadable(chunk, stride);
        }

        std::optional<WalkedEntry> ReadArrayEntry(ValidationMemoryView &memory, const NameArrayFields &fields,
                                                  uintptr_t chunk, uint64_t chunkIndex, uint64_t withinChunk,
                                                  NameValidation &validation)
        {
            const uint64_t slotOffset = withinChunk * static_cast<uint64_t>(fields.SlotStride);
            uintptr_t address = 0;
            if (!ReadArrayBytes(memory, chunk, slotOffset, &address, sizeof(address)))
            {
                Fail(validation, "array-slot-unreadable");
                return std::nullopt;
            }
            if (address == 0)
                return std::nullopt;

            uint32_t raw = 0;
            if (!ReadArrayBytes(memory, address, static_cast<uint64_t>(fields.EntryIndexOffset), &raw, sizeof(raw)))
            {
                Fail(validation, "array-entry-index-unreadable");
                return std::nullopt;
            }
            ++validation.ElementIndexTested;
            const uint64_t expected = (chunkIndex << fields.ChunkShift) + withinChunk;
            if ((raw >> 1) != expected)
            {
                Fail(validation, "array-element-index");
                return std::nullopt;
            }
            ++validation.ElementIndexMatched;

            WalkedEntry walked;
            walked.Address = address;
            walked.ConsumedBefore = slotOffset;
            EntryRead &entry = walked.Entry;
            entry.Wide = (raw & 1u) != 0;
            const size_t width = entry.Wide ? sizeof(uint16_t) : sizeof(uint8_t);
            const size_t stringOffset = static_cast<size_t>(fields.StringOffset);
            const size_t textCapacity = kMaxTextLength * width;
            std::array<uint8_t, kMaxTextLength * sizeof(uint16_t)> text{};
            // 按窗口读取文本并在本地找结尾零：逐字符读会放大远程读取次数，整块读会越过不可读页尾
            constexpr size_t kTextWindow = 64;
            size_t read = 0;
            size_t length = 0;
            bool terminated = false;
            while (!terminated && read < textCapacity)
            {
                size_t want = std::min(kTextWindow, textCapacity - read);
                const auto textAddress = AddOffset(address, static_cast<int64_t>(stringOffset + read));
                if (!textAddress)
                {
                    Fail(validation, "array-text-overflow");
                    return std::nullopt;
                }
                while (want >= width && !memory.IsReadable(*textAddress, want))
                    want = (want / 2) / width * width;
                memory.SetCapture(false);
                const bool readable = want >= width &&
                                      ReadArrayBytes(memory, address, stringOffset + read, text.data() + read, want);
                memory.SetCapture(true);
                if (!readable)
                {
                    memory.MarkRequiredReadFailed();
                    Fail(validation, "array-text-unreadable");
                    return std::nullopt;
                }
                for (size_t position = read; position < read + want; position += width)
                {
                    if (text[position] == 0 && (!entry.Wide || text[position + 1] == 0))
                    {
                        length = position / width;
                        terminated = true;
                        break;
                    }
                }
                read += want;
            }
            if (!terminated)
            {
                Fail(validation, "array-text-unterminated");
                return std::nullopt;
            }
            const auto stringAddress = AddOffset(address, static_cast<int64_t>(stringOffset));
            if (!stringAddress)
            {
                Fail(validation, "array-text-overflow");
                return std::nullopt;
            }
            memory.CaptureBytes(*stringAddress, text.data(), (length + 1) * width);
            entry.Length = length;
            entry.Text.assign(text.data(), text.data() + length * width);
            entry.Size = stringOffset + length * width;
            return walked;
        }

        bool DecodeArraySample(const EntryRead &entry, const NameTextCodec &decoder, NameValidation &validation)
        {
            std::vector<uint8_t> text = entry.Text;
            if (!decoder.Apply(text.data(), text.size(), entry.Length, entry.Wide) || !PlausibleText(text, entry.Wide))
                return false;
            if (entry.Wide)
                ++validation.WideSamples;
            else
                ++validation.NarrowSamples;
            return true;
        }

        bool ValidateArrayAt(ValidationMemoryView &memory, const NameArrayFields &fields, uintptr_t root,
                             const NameValidationOptions &options, NameValidation &validation)
        {
            validation.Root = root;
            if (fields.ChunksOffset < 0 || fields.ChunksOffset > 4096 ||
                fields.SlotStride < static_cast<int32_t>(sizeof(uintptr_t)) || fields.SlotStride > 64 ||
                fields.SlotStride % 4 != 0 || fields.ChunkShift < 8 || fields.ChunkShift > 24 ||
                fields.EntryIndexOffset < 0 || fields.EntryIndexOffset > 64 ||
                fields.StringOffset < fields.EntryIndexOffset + static_cast<int32_t>(sizeof(uint32_t)) ||
                fields.StringOffset > 128)
            {
                Fail(validation, "layout-fields-invalid");
                return false;
            }
            const auto chunksAddress = AddOffset(root, fields.ChunksOffset);
            uintptr_t chunk0 = 0;
            if (!chunksAddress || !ReadArrayBytes(memory, *chunksAddress, 0, &chunk0, sizeof(chunk0)))
            {
                Fail(validation, "array-chunks-unreadable");
                return false;
            }
            if (!ArrayChunkReadable(memory, chunk0, static_cast<size_t>(fields.SlotStride)))
            {
                Fail(validation, "array-chunk0-unreadable");
                return false;
            }
            validation.BlocksAddress = *chunksAddress;
            validation.Block0 = chunk0;
            validation.RootUsable = true;

            const size_t stride = static_cast<size_t>(fields.SlotStride);
            const uint64_t slotCount = uint64_t{1} << fields.ChunkShift;
            validation.BlockSize = static_cast<uint32_t>(std::min<uint64_t>(slotCount * stride, UINT32_MAX));
            validation.LayoutConsistent = true;
            if (options.MaxSampledEntries == 0 || options.MaxSampledBlocks == 0 || options.SamplesPerBlock == 0)
            {
                Fail(validation, "sample-budget-empty");
                return false;
            }

            std::vector<WalkedEntry> walked;
            const uint64_t knownLimit = std::min<uint64_t>({slotCount, kMaxKnownWalk, 2048});
            for (uint64_t slot = 0; slot < knownLimit; ++slot)
            {
                auto entry = ReadArrayEntry(memory, fields, chunk0, 0, slot, validation);
                if (!entry)
                {
                    if (!validation.Failure.empty())
                        return false;
                    break;
                }
                walked.push_back(std::move(*entry));
            }
            if (walked.empty())
            {
                Fail(validation, "array-entry0-unreadable");
                return false;
            }
            validation.FirstEntryHex = HexBytes(walked.front().Entry.Text);

            std::vector<std::string> anchor;
            const std::optional<SequenceMatch> match = MatchKnownNames(walked, anchor);
            if (!match || !match->Strong)
            {
                std::string detail = "anchor=";
                if (anchor.empty())
                    detail += "(none)";
                for (size_t index = 0; index < anchor.size(); ++index)
                {
                    if (index != 0)
                        detail += ",";
                    detail += anchor[index];
                }
                if (match)
                {
                    detail += " family=" + std::string(NameTextFamilyName(match->Decoder.Family)) +
                              " matched=" + std::to_string(match->Matched) +
                              " plausible=" + std::to_string(match->Plausible) + "/" +
                              std::to_string(match->Walked) +
                              " names=" + match->NamesPreview;
                }
                detail += " prefix=" +
                          DescribePrefix(walked, match ? match->Decoder : NameTextCodec{}, 6);
                if (!match || match->Decoder.Family != NameTextFamily::LengthSchedule)
                    detail += " schedule_prefix=" +
                              DescribePrefix(walked, NameTextCodec{NameTextFamily::LengthSchedule, 0}, 6);
                Fail(validation, "known-names", std::move(detail));
                return false;
            }
            if (match->Walked != 0 && match->Plausible * 4 < match->Walked * 3)
            {
                Fail(validation, "known-plausible-ratio",
                     "plausible=" + std::to_string(match->Plausible) + "/" +
                         std::to_string(match->Walked) +
                         " names=" + match->NamesPreview);
                return false;
            }
            validation.Decoder = match->Decoder;
            validation.KnownMatched = match->Matched;
            validation.KnownPlausible = match->Plausible;
            validation.KnownWalked = match->Walked;
            validation.KnownNamesPreview = match->NamesPreview;
            const NameTextCodec &decoder = *validation.Decoder;

            size_t remainingSamples = options.MaxSampledEntries;
            const size_t perChunk = std::min(static_cast<size_t>(slotCount), std::max<size_t>(1, options.SamplesPerBlock));
            // 首块样本沿用前缀数据，通过条件仍由已知名比例决定
            validation.Block0Samples = std::min({walked.size(), perChunk, remainingSamples});
            for (size_t slot = 0; slot < validation.Block0Samples; ++slot)
            {
                if (DecodeArraySample(walked[slot].Entry, decoder, validation))
                    ++validation.Block0Valid;
            }
            remainingSamples -= validation.Block0Samples;

            validation.AllocatedBlocks = 1;
            const uint64_t lastChunk = std::min<uint64_t>(options.MaxSampledBlocks, (UINT32_MAX >> 1) / slotCount);
            for (uint64_t chunkIndex = 1; chunkIndex <= lastChunk; ++chunkIndex)
            {
                uintptr_t chunk = 0;
                if (!ReadArrayBytes(memory, *chunksAddress, chunkIndex * sizeof(uintptr_t), &chunk, sizeof(chunk)))
                {
                    Fail(validation, "array-chunk-pointer-unreadable");
                    return false;
                }
                if (chunk == 0)
                    break;
                if (!ArrayChunkReadable(memory, chunk, stride))
                {
                    Fail(validation, "array-chunk-unreadable");
                    return false;
                }
                ++validation.AllocatedBlocks;
                const size_t sampleCount = std::min(perChunk, remainingSamples);
                if (sampleCount == 0)
                {
                    Fail(validation, "sample-budget-empty");
                    return false;
                }
                size_t sampled = 0;
                for (size_t slot = 0; slot < sampleCount; ++slot)
                {
                    const auto entry = ReadArrayEntry(memory, fields, chunk, chunkIndex, slot, validation);
                    if (!entry)
                    {
                        if (!validation.Failure.empty())
                            return false;
                        break;
                    }
                    ++validation.HighBlockSamples;
                    ++sampled;
                    if (!DecodeArraySample(entry->Entry, decoder, validation))
                    {
                        Fail(validation, "sample-consistency",
                             "chunk=" + std::to_string(chunkIndex) + " site=" + common::Hex(chunk) +
                                 " slot=" + std::to_string(slot));
                        return false;
                    }
                    ++validation.HighBlockValid;
                }
                remainingSamples -= sampled;
                if (sampled == 0 || remainingSamples == 0)
                    break;
            }
            if (validation.Block0Samples == 0 || validation.Block0Samples != validation.Block0Valid ||
                validation.HighBlockSamples != validation.HighBlockValid ||
                (validation.AllocatedBlocks > 1 && validation.HighBlockSamples == 0) ||
                validation.ElementIndexTested == 0 || validation.ElementIndexTested != validation.ElementIndexMatched)
            {
                Fail(validation, "sample-consistency");
                return false;
            }
            validation.DecoderValidated = true;
            validation.LayoutDetail = "family=array chunks=" + std::to_string(validation.AllocatedBlocks) +
                                      " slots=" + std::to_string(slotCount) + " stride=" + std::to_string(stride);
            return true;
        }

        bool ValidateAt(ValidationMemoryView &memory, const NameStoreContract &contract, uintptr_t root,
                        const NameValidationOptions &options, NameValidation &validation)
        {
            validation.Family = contract.Family;
            validation.Root = root;
            if (root == 0 || !memory.IsInitialized())
            {
                Fail(validation, root == 0 ? "root-unresolved" : "memory-uninitialized");
                return false;
            }
            return contract.Family == NameStoreFamily::Pool
                       ? ValidatePoolAt(memory, contract, root, options, validation)
                       : ValidateArrayAt(memory, contract.NameArray, root, options, validation);
        }

        void FinishValidation(NameValidation &validation, ValidationReadState &state, bool complete)
        {
            validation.AddressSpaceChanged = state.AddressSpaceChanged ||
                                             state.Memory.AddressSpaceGeneration() != state.Generation;
            validation.SnapshotChanged = validation.SnapshotChanged || state.SnapshotChanged;
            validation.ReadBudgetExhausted = state.BudgetExhausted;
            validation.RequiredReadFailed = validation.RequiredReadFailed || state.SnapshotReadFailed;
            validation.ReadOperations = state.Operations;
            validation.ReadBytes = state.Bytes;
            validation.ReadFailures = state.Failures;
            validation.EvidenceComplete = complete && !validation.AddressSpaceChanged &&
                                          !validation.SnapshotChanged && !validation.ReadBudgetExhausted &&
                                          !validation.ResourceLimitReached;
            if (validation.AddressSpaceChanged)
                Fail(validation, "address-space-changed");
            else if (validation.ReadBudgetExhausted)
                Fail(validation, "read-budget-exhausted");
            else if (validation.ResourceLimitReached)
                Fail(validation, "published-block-limit");
            else if (validation.SnapshotChanged)
                Fail(validation, "snapshot-changed");
            else if (state.SnapshotReadFailed)
                Fail(validation, "snapshot-unreadable");
            else if (validation.RootAmbiguous)
                Fail(validation, "root-ambiguous");
            else if (!validation.EvidenceComplete && validation.Failure.empty())
                Fail(validation, "validation-incomplete");
        }
    } // namespace

    NameValidation ValidateNameStoreAt(const MemoryView &memory, const NameStoreContract &contract,
                                       uintptr_t root, size_t contractIndex, const NameValidationOptions &options)
    {
        NameValidation result;
        result.ContractIndex = contractIndex;
        result.Family = contract.Family;
        result.AttemptedRoots = 1;
        ValidationReadState state(memory, options);
        ValidationMemoryView view(state);
        bool complete = ValidateAt(view, contract, root, options, result);
        result.SnapshotChanged = result.SnapshotChanged || view.SnapshotChanged();
        result.RequiredReadFailed = view.RequiredReadFailed();
        complete = complete && !result.RequiredReadFailed && !result.SnapshotChanged;
        if (complete)
            complete = VerifySnapshot(state, view.TakeReads());
        FinishValidation(result, state, complete);
        return result;
    }

    NameValidation ValidateNameStore(const MemoryView &memory, const NameStoreContract &contract,
                                     size_t contractIndex, const NameValidationOptions &options)
    {
        NameValidation result;
        result.ContractIndex = contractIndex;
        result.Family = contract.Family;

        std::vector<uintptr_t> roots;
        bool rootOverflow = false;
        const auto addRoot = [&](uintptr_t value)
        {
            if (value == 0 || std::find(roots.begin(), roots.end(), value) != roots.end())
                return;
            if (roots.size() >= options.MaxRootCandidates)
                rootOverflow = true;
            else
                roots.push_back(value);
        };
        addRoot(contract.Root);
        for (const uintptr_t hint : options.RootHints)
        {
            addRoot(hint);
            if (rootOverflow)
                break;
        }
        const size_t directRoots = roots.size();
        const int32_t tableOffset = contract.Family == NameStoreFamily::Pool ? contract.NamePool.BlocksOffset
                                                                             : contract.NameArray.ChunksOffset;
        if (tableOffset > 0 && !rootOverflow)
        {
            for (size_t index = 0; index < directRoots; ++index)
            {
                const auto root = AddOffset(roots[index], -static_cast<int64_t>(tableOffset));
                if (root)
                    addRoot(*root);
                if (rootOverflow)
                    break;
            }
        }
        if (roots.empty())
        {
            Fail(result, rootOverflow ? "root-limit" : "root-unresolved");
            return result;
        }

        ValidationReadState state(memory, options);
        std::vector<SnapshotRead> reads;
        bool validated = false;
        bool ambiguous = false;
        bool candidateIncomplete = false;
        bool resourceLimitReached = false;
        bool requiredReadFailed = false;
        size_t attempted = 0;
        int bestScore = -1;
        for (const uintptr_t root : roots)
        {
            if (state.BudgetExhausted || state.AddressSpaceChanged)
                break;
            NameValidation attempt;
            attempt.ContractIndex = contractIndex;
            ValidationMemoryView view(state);
            ++attempted;
            const bool accepted = ValidateAt(view, contract, root, options, attempt);
            attempt.SnapshotChanged = attempt.SnapshotChanged || view.SnapshotChanged();
            state.SnapshotChanged = state.SnapshotChanged || attempt.SnapshotChanged;
            resourceLimitReached = resourceLimitReached || attempt.ResourceLimitReached;
            requiredReadFailed = requiredReadFailed || (attempt.LayoutConsistent && view.RequiredReadFailed());
            candidateIncomplete = candidateIncomplete || attempt.ResourceLimitReached ||
                                  (attempt.LayoutConsistent &&
                                   (view.RequiredReadFailed() || attempt.SnapshotChanged || state.SnapshotReadFailed));
            if (accepted && !view.RequiredReadFailed() && !attempt.SnapshotChanged)
            {
                auto evidence = view.TakeReads();
                reads.insert(reads.end(), std::make_move_iterator(evidence.begin()),
                             std::make_move_iterator(evidence.end()));
                if (!validated)
                    result = std::move(attempt);
                else if (result.BlocksAddress != attempt.BlocksAddress)
                    ambiguous = true;
                validated = true;
                continue;
            }
            const int score = (attempt.LayoutConsistent ? 8 : 0) + (attempt.BoundaryReadable ? 4 : 0) +
                              (attempt.RootUsable ? 2 : 0) + static_cast<int>(attempt.KnownMatched);
            if (!validated && score > bestScore)
            {
                bestScore = score;
                result = std::move(attempt);
            }
        }
        result.AttemptedRoots = attempted;
        result.RootAmbiguous = ambiguous;
        result.ResourceLimitReached = resourceLimitReached;
        result.RequiredReadFailed = result.RequiredReadFailed || requiredReadFailed;
        bool complete = validated && !candidateIncomplete && !rootOverflow && attempted == roots.size();
        if (complete)
            complete = VerifySnapshot(state, reads);
        if (rootOverflow)
            Fail(result, "root-limit");
        else if (!validated && result.Failure.empty())
            Fail(result, "validation-failed");
        FinishValidation(result, state, complete);
        return result;
    }
} // namespace nextdumper::analysis
