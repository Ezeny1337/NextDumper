#include "nextdumper/analysis/NameStoreScanner.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "nextdumper/common/UeHardcodedNames.hpp"
#include "nextdumper/decoding/NameTextCodec.hpp"

namespace nextdumper::analysis
{
    namespace
    {
        constexpr size_t kScanWindow = 64 * 1024;
        constexpr size_t kProbeBytes = 132;
        constexpr size_t kArraySamples = 16;
        constexpr size_t kKnownSamples = 8;
        static_assert(kKnownSamples == kNamePoolNarrowPrefixWitnessCount);
        constexpr uint64_t kMaxBlockBytes = 64ull * 1024 * 1024;

        enum class ProbeState : uint8_t
        {
            Match,
            Mismatch,
            Unknown,
            Unresolved,
        };

        std::optional<uintptr_t> Add(uintptr_t base, uint64_t offset)
        {
            if (offset > UINTPTR_MAX || base > UINTPTR_MAX - static_cast<uintptr_t>(offset))
                return std::nullopt;
            return base + static_cast<uintptr_t>(offset);
        }

        std::optional<uintptr_t> AddSigned(uintptr_t base, int64_t offset)
        {
            if (offset >= 0)
                return Add(base, static_cast<uint64_t>(offset));
            const uint64_t amount = static_cast<uint64_t>(-(offset + 1)) + 1;
            if (amount > UINTPTR_MAX || base < static_cast<uintptr_t>(amount))
                return std::nullopt;
            return base - static_cast<uintptr_t>(amount);
        }

        class ScanMemory final : public MemoryView
        {
        public:
            ScanMemory(const MemoryView &source, const NameStoreScanOptions &options)
                : source_(source), maxOperations_(options.MaxReadOperations), maxBytes_(options.MaxReadBytes),
                  generation_(source.AddressSpaceGeneration()) {}

            bool IsInitialized() const override { return source_.IsInitialized(); }
            bool IsReadable(uintptr_t address, size_t size) const override { return source_.IsReadable(address, size); }
            bool IsExecutable(uintptr_t address, size_t size) const override { return source_.IsExecutable(address, size); }
            std::span<const memory::MemoryRegion> Regions() const override { return source_.Regions(); }
            uint64_t AddressSpaceGeneration() const override { return source_.AddressSpaceGeneration(); }
            memory::ReadResult ReadBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, false);
            }
            memory::ReadResult ReadFreshBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, true);
            }
            uint64_t Operations() const { return operations_; }
            uint64_t Bytes() const { return bytes_; }
            bool Exhausted() const { return exhausted_; }
            bool Cancelled() const { return cancelled_; }
            bool Changed() const { return changed_ || source_.AddressSpaceGeneration() != generation_; }
            bool Stopped() const { return exhausted_ || cancelled_ || Changed() || terminal_; }
            memory::ReadError TerminalError() const { return terminalError_; }

        private:
            memory::ReadResult Read(uintptr_t address, void *buffer, size_t size, bool fresh) const
            {
                if (Changed())
                {
                    changed_ = true;
                    return {memory::ReadError::AddressSpaceChanged, address, size, 0};
                }
                if (cancelled_ || terminal_)
                    return {terminalError_, address, size, 0};
                if (size == 0 || buffer == nullptr || address > UINTPTR_MAX - (size - 1))
                    return {memory::ReadError::InvalidArgument, address, size, 0};
                if (exhausted_ || operations_ >= maxOperations_ || bytes_ > maxBytes_ || size > maxBytes_ - bytes_)
                {
                    exhausted_ = true;
                    return {memory::ReadError::ProbeLimit, address, size, 0};
                }
                ++operations_;
                bytes_ += size;
                const auto result = fresh ? source_.ReadFreshBytes(address, buffer, size)
                                          : source_.ReadBytes(address, buffer, size);
                if (result.error == memory::ReadError::ProbeLimit || result.error == memory::ReadError::LimitExceeded)
                    exhausted_ = true;
                if (result.error == memory::ReadError::Cancelled)
                {
                    cancelled_ = true;
                    terminalError_ = result.error;
                }
                if (result.error == memory::ReadError::AddressSpaceChanged || Changed())
                    changed_ = true;
                if (result.error == memory::ReadError::TargetExited || result.error == memory::ReadError::AccessDenied ||
                    result.error == memory::ReadError::NotInitialized)
                {
                    terminal_ = true;
                    terminalError_ = result.error;
                }
                return result;
            }

            const MemoryView &source_;
            uint64_t maxOperations_;
            uint64_t maxBytes_;
            uint64_t generation_;
            mutable uint64_t operations_ = 0;
            mutable uint64_t bytes_ = 0;
            mutable bool exhausted_ = false;
            mutable bool cancelled_ = false;
            mutable bool changed_ = false;
            mutable bool terminal_ = false;
            mutable memory::ReadError terminalError_ = memory::ReadError::None;
        };

        struct Probe
        {
            std::array<uint8_t, kProbeBytes> Bytes{};
            size_t Size = 0;
            ProbeState State = ProbeState::Mismatch;

            template <typename T>
            bool At(size_t offset, T &value) const
            {
                if (offset > Size || sizeof(T) > Size - offset)
                    return false;
                std::memcpy(&value, Bytes.data() + offset, sizeof(T));
                return true;
            }
        };

        Probe ReadProbe(const MemoryView &memory, uintptr_t address)
        {
            Probe probe;
            size_t size = kProbeBytes;
            while (size >= sizeof(uintptr_t) &&
                   (!Add(address, size - 1) || !memory.IsReadable(address, size)))
                size -= sizeof(uint32_t);
            if (address == 0 || size < sizeof(uintptr_t))
                return probe;
            if (!memory.ReadBytes(address, probe.Bytes.data(), size).Ok())
            {
                probe.State = ProbeState::Unknown;
                return probe;
            }
            probe.Size = size;
            probe.State = ProbeState::Match;
            return probe;
        }

        std::vector<NameTextCodec> NoneDecoders(const uint8_t *bytes)
        {
            constexpr std::array<uint8_t, 4> none{'N', 'o', 'n', 'e'};
            std::vector<NameTextCodec> result;
            const uint8_t key = bytes[0] ^ none[0];
            bool xorMatch = true;
            for (size_t index = 0; index < none.size(); ++index)
                xorMatch = xorMatch && (bytes[index] ^ key) == none[index];
            if (xorMatch)
                result.push_back({key == 0 ? NameTextFamily::Identity : NameTextFamily::ByteXor, key});
            std::array<uint8_t, 4> decoded{};
            std::copy_n(bytes, decoded.size(), decoded.begin());
            const NameTextCodec schedule{NameTextFamily::LengthSchedule, 0};
            if (schedule.Apply(decoded.data(), decoded.size(), decoded.size(), false) && decoded == none)
                result.push_back(schedule);
            return result;
        }

        bool KnownName(std::string_view text)
        {
            return std::find(std::begin(common::kUeHardcodedNames), std::end(common::kUeHardcodedNames), text) !=
                   std::end(common::kUeHardcodedNames);
        }

        bool Printable(const std::vector<uint8_t> &bytes, bool wide)
        {
            if (bytes.empty())
                return false;
            if (!wide)
                return std::all_of(bytes.begin(), bytes.end(), [](uint8_t byte)
                                   { return byte >= 0x20 && byte <= 0x7E; });
            std::string decoded;
            return decoding::DecodeUtf16LeToUtf8(bytes.data(), bytes.size(), decoded) &&
                   decoding::IsPrintableUtf8(decoded);
        }

        using Path = std::vector<std::pair<uintptr_t, uintptr_t>>;

        struct References
        {
            std::vector<Path> Paths;
            bool Truncated = false;
        };

        struct PoolPrefix
        {
            NamePoolFields Fields;
            NameTextCodec Decoder;
            uint64_t Bytes = 0;
            bool CodeShape = false;
            uintptr_t SourceTable = 0;
            size_t CodeShapeId = 0;
            std::set<int32_t> Strides;
            std::array<uint64_t, kKnownSamples> EntryOffsets{};
            std::array<uint16_t, kKnownSamples> Headers{};
            std::array<std::string, kKnownSamples> Names{};
            std::vector<uint8_t> Snapshot;
        };

        bool SamePoolObservation(const PoolPrefix &left, const PoolPrefix &right)
        {
            // 不同 stride 假设可能产生完全相同的条目起点；前缀本身不能区分这些假设
            return left.Fields.HeaderOffset == right.Fields.HeaderOffset &&
                   left.Fields.StringOffset == right.Fields.StringOffset &&
                   left.Fields.LengthShift == right.Fields.LengthShift &&
                   left.Decoder.Family == right.Decoder.Family && left.Decoder.Key == right.Decoder.Key &&
                   left.EntryOffsets == right.EntryOffsets && left.Headers == right.Headers &&
                   left.Names == right.Names && left.Snapshot == right.Snapshot;
        }

        struct Anchor
        {
            std::vector<PoolPrefix> Pools;
            std::vector<int32_t> StringOffsets;
            uintptr_t Entry0 = 0;
            bool Unknown = false;
        };

        struct PoolShape
        {
            NamePoolFields Fields;
            std::vector<EvidenceStep> Evidence;
            uintptr_t TableAddress = 0;
            size_t CodeShapeId = 0;
        };

        struct Root
        {
            uintptr_t Address = 0;
            References Refs;
            bool Explicit = false;
        };

        struct Table
        {
            uintptr_t Address = 0;
            uintptr_t FirstBlock = 0;
            References Refs;
            bool Explicit = false;
        };

        struct Geometry
        {
            ProbeState State = ProbeState::Unresolved;
            std::vector<uintptr_t> Blocks;
            uint64_t Extent = 0;
            bool BoundaryReadable = false;
            uint32_t CurrentBlock = 0;
            uint32_t ByteCursor = 0;
            int32_t CurrentBlockOffset = -1;
            int32_t ByteCursorOffset = -1;
        };

        struct Candidate
        {
            NameStoreContract Contract;
            NameValidation Validation;
            size_t TableIndex = 0;
            uint64_t PrefixBytes = 0;
            Geometry Storage;
            bool Accepted = false;
            bool Incomplete = false;
            bool Unresolved = false;
            bool StrongShape = false;
            std::optional<PoolPrefix> Prefix;
            bool CoveredObservation = false;
            bool PrefixContradicted = false;
            std::string UnresolvedReason;
        };

        using CodeShapeIdentity = std::vector<std::tuple<EvidenceKind, uintptr_t, uint64_t>>;
        using CandidateKey = std::tuple<uintptr_t, NameStoreFamily, std::array<int32_t, 7>, CodeShapeIdentity>;

        CandidateKey Key(const NameStoreContract &contract)
        {
            CodeShapeIdentity codeShapeIdentity;
            const bool hasCodeShapeWitness =
                std::any_of(contract.Evidence.begin(), contract.Evidence.end(), [](const EvidenceStep &step)
                            { return step.Kind == EvidenceKind::CodeDataTableShapeWitness; });
            if (hasCodeShapeWitness)
            {
                for (const EvidenceStep &step : contract.Evidence)
                    codeShapeIdentity.emplace_back(step.Kind, step.Site, step.Value);
            }
            if (contract.Family == NameStoreFamily::Pool)
            {
                const auto &fields = contract.NamePool;
                return {contract.Root, contract.Family, {fields.BlocksBit, fields.EntryStride, fields.HeaderOffset, fields.StringOffset, fields.LengthShift, fields.WideMask, 0}, std::move(codeShapeIdentity)};
            }
            const auto &fields = contract.NameArray;
            return {contract.Root, contract.Family, {fields.ChunkShift, fields.SlotStride, fields.EntryIndexOffset, fields.StringOffset, 0, 0, 0}, std::move(codeShapeIdentity)};
        }

        class Scanner
        {
        public:
            Scanner(const ImageModel &image, std::span<const NameStoreContract> contracts,
                    std::span<const uintptr_t> hints, const NameStoreScanOptions &options)
                : image_(image), memory_(image.Memory(), options), code_(contracts), hints_(hints), options_(options) {}

            NameStoreScanResult Run()
            {
                if (!image_.IsValid() || image_.Module().pointerWidth != sizeof(uintptr_t))
                {
                    result_.Error = "image-or-pointer-width-invalid";
                    return std::move(result_);
                }
                if (options_.RootWindowBytes < sizeof(uintptr_t) || options_.RootWindowBytes > 4096 ||
                    options_.MaxReferencePaths == 0 || options_.MaxGeometryBlocks == 0 ||
                    options_.MaxGeometryBlocks > UINT32_MAX)
                {
                    result_.Error = "invalid-name-scan-limits";
                    return std::move(result_);
                }
                SeedRoots();
                std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
                for (const auto &segment : image_.Module().segments)
                {
                    if (segment.readable && segment.writable && segment.end > segment.start)
                        ranges.emplace_back(segment.start, segment.end);
                }
                std::sort(ranges.begin(), ranges.end());
                std::vector<std::pair<uintptr_t, uintptr_t>> merged;
                for (const auto &range : ranges)
                {
                    if (!merged.empty() && range.first <= merged.back().second)
                        merged.back().second = std::max(merged.back().second, range.second);
                    else
                        merged.push_back(range);
                }
                for (const auto &[start, end] : merged)
                {
                    if (end - start > UINT64_MAX - result_.PlannedBytes)
                    {
                        result_.ResourceLimitReached = true;
                        return Finish();
                    }
                    result_.PlannedBytes += end - start;
                }
                std::array<uint8_t, kScanWindow> buffer{};
                uint64_t requested = 0;
                for (const auto &[start, end] : merged)
                {
                    for (uintptr_t at = start; at < end && !memory_.Stopped();)
                    {
                        if (requested >= options_.MaxScanBytes)
                        {
                            result_.BudgetExhausted = true;
                            break;
                        }
                        size_t bytes = static_cast<size_t>(std::min<uint64_t>(
                            {buffer.size(), end - at, options_.MaxScanBytes - requested}));
                        // 非末尾窗口结束在指针边界，避免跨窗口漏掉完整指针槽
                        if (bytes < end - at && bytes > sizeof(uintptr_t))
                            bytes -= (at + bytes) % sizeof(uintptr_t);
                        requested += bytes;
                        if (!memory_.ReadBytes(at, buffer.data(), bytes).Ok())
                        {
                            ++result_.ScanReadFailures;
                            at += bytes;
                            continue;
                        }
                        result_.ScannedBytes += bytes;
                        const size_t misalignment = at % sizeof(uintptr_t);
                        const size_t first = misalignment == 0 ? 0 : sizeof(uintptr_t) - misalignment;
                        for (size_t offset = first; offset + sizeof(uintptr_t) <= bytes && !memory_.Stopped();
                             offset += sizeof(uintptr_t))
                        {
                            uintptr_t pointer = 0;
                            std::memcpy(&pointer, buffer.data() + offset, sizeof(pointer));
                            if (!ReadablePointer(pointer))
                                continue;
                            const uintptr_t slot = at + offset;
                            InspectTable(slot, pointer, {}, expectedTables_.contains(slot) || expectedTables_.contains(pointer));
                            AddRoot(pointer, {{slot, pointer}}, false);
                        }
                        at += bytes;
                    }
                }
                for (const Root &root : roots_)
                {
                    if (memory_.Stopped())
                        break;
                    std::vector<uint8_t> window(options_.RootWindowBytes);
                    size_t bytes = window.size();
                    while (bytes >= sizeof(uintptr_t) &&
                           (!Add(root.Address, bytes - 1) || !memory_.IsReadable(root.Address, bytes)))
                        bytes -= sizeof(uintptr_t);
                    if (bytes < sizeof(uintptr_t) || !memory_.ReadBytes(root.Address, window.data(), bytes).Ok())
                    {
                        ++result_.RootWindowReadFailures;
                        if (root.Explicit)
                        {
                            ++result_.CandidateReadFailures;
                            result_.ValidationIncomplete = true;
                        }
                        continue;
                    }
                    for (size_t offset = 0; offset + sizeof(uintptr_t) <= bytes && !memory_.Stopped(); offset += sizeof(uintptr_t))
                    {
                        const auto slot = Add(root.Address, offset);
                        uintptr_t pointer = 0;
                        std::memcpy(&pointer, window.data() + offset, sizeof(pointer));
                        if (!slot || !ReadablePointer(pointer))
                            continue;
                        for (const Path &basePath : root.Refs.Paths)
                        {
                            Path path = basePath;
                            if (path.size() >= options_.MaxReferencePaths)
                            {
                                result_.ResourceLimitReached = true;
                                continue;
                            }
                            path.emplace_back(*slot, pointer);
                            InspectTable(*slot, pointer, path,
                                         expectedTables_.contains(*slot) || expectedTables_.contains(pointer));
                        }
                    }
                }
                return Finish();
            }

        private:
            bool ReadablePointer(uintptr_t address) const
            {
                return address >= 0x10000 && address % alignof(uintptr_t) == 0 &&
                       memory_.IsReadable(address, sizeof(uintptr_t)) &&
                       !memory_.IsExecutable(address, sizeof(uintptr_t));
            }

            bool AddReference(References &references, const Path &path)
            {
                if (std::find(references.Paths.begin(), references.Paths.end(), path) != references.Paths.end())
                    return false;
                if (references.Paths.size() < options_.MaxReferencePaths)
                {
                    references.Paths.push_back(path);
                    ++result_.ReferencePaths;
                }
                else
                {
                    references.Truncated = true;
                    if (path.empty())
                        references.Paths.back() = path;
                }
                return true;
            }

            void AddRoot(uintptr_t address, const Path &path, bool explicitRoot)
            {
                if (!ReadablePointer(address))
                {
                    if (explicitRoot && address != 0)
                        result_.ValidationIncomplete = true;
                    return;
                }
                const auto found = rootMap_.find(address);
                if (found != rootMap_.end())
                {
                    Root &root = roots_[found->second];
                    root.Explicit = root.Explicit || explicitRoot;
                    AddReference(root.Refs, path);
                    return;
                }
                if (roots_.size() >= options_.MaxPointerRoots)
                {
                    result_.ResourceLimitReached = true;
                    return;
                }
                Root root;
                root.Address = address;
                root.Explicit = explicitRoot;
                AddReference(root.Refs, path);
                rootMap_.emplace(address, roots_.size());
                roots_.push_back(std::move(root));
            }

            void AppendEvidence(std::vector<EvidenceStep> &target, const std::vector<EvidenceStep> &source)
            {
                for (const auto &step : source)
                {
                    const auto same = [&](const EvidenceStep &other)
                    { return other.Kind == step.Kind && other.Site == step.Site && other.Value == step.Value; };
                    if (std::find_if(target.begin(), target.end(), same) == target.end() &&
                        target.size() < options_.MaxCodeEvidence)
                        target.push_back(step);
                }
            }

            void SeedRoots()
            {
                size_t processed = 0;
                for (const auto &contract : code_)
                {
                    const size_t codeShapeId = processed;
                    if (processed++ >= options_.MaxCandidates)
                    {
                        result_.ResourceLimitReached = true;
                        break;
                    }
                    if (contract.Family == NameStoreFamily::Pool)
                    {
                        if (contract.Root == 0)
                        {
                            if (contract.NamePool.Complete())
                            {
                                ++result_.CodePoolShapes;
                                ++result_.CodePoolShapesRootUnresolved;
                                NamePoolFields fields = contract.NamePool;
                                fields.BlocksOffset = 0;
                                PoolShape shape{fields, {}, 0, codeShapeId};
                                AppendEvidence(shape.Evidence, contract.Evidence);
                                poolShapes_.push_back(std::move(shape));
                            }
                            continue;
                        }
                        if (!contract.NamePool.Complete() || contract.NamePool.BlocksOffset < 0)
                            continue;
                        ++result_.CodePoolShapes;
                        const auto tableAddress = Add(contract.Root, static_cast<uint64_t>(contract.NamePool.BlocksOffset));
                        if (!tableAddress)
                        {
                            result_.ValidationIncomplete = true;
                            continue;
                        }
                        NamePoolFields fields = contract.NamePool;
                        fields.BlocksOffset = 0;
                        PoolShape shape{fields, {}, *tableAddress, codeShapeId};
                        AppendEvidence(shape.Evidence, contract.Evidence);
                        poolShapes_.push_back(std::move(shape));
                    }
                    if (contract.Root != 0)
                    {
                        AddRoot(contract.Root, {}, true);
                        const int32_t offset = contract.Family == NameStoreFamily::Pool ? contract.NamePool.BlocksOffset
                                                                                        : contract.NameArray.ChunksOffset;
                        if (offset >= 0 && offset <= 4096)
                        {
                            if (const auto table = Add(contract.Root, static_cast<uint64_t>(offset)))
                            {
                                expectedTables_.insert(*table);
                                AddRoot(*table, {}, true);
                            }
                        }
                    }
                }
                size_t hinted = 0;
                for (const uintptr_t hint : hints_)
                {
                    if (hinted++ >= options_.MaxPointerRoots)
                    {
                        result_.ResourceLimitReached = true;
                        break;
                    }
                    expectedTables_.insert(hint);
                    AddRoot(hint, {}, true);
                    size_t shapes = 0;
                    for (const auto &contract : code_)
                    {
                        if (shapes++ >= options_.MaxCandidates)
                            break;
                        const int32_t offset = contract.Family == NameStoreFamily::Pool ? contract.NamePool.BlocksOffset
                                                                                        : contract.NameArray.ChunksOffset;
                        if (offset < 0 || offset > 4096)
                            continue;
                        if (const auto table = Add(hint, static_cast<uint64_t>(offset)))
                        {
                            if (expectedTables_.size() >= options_.MaxPointerRoots && !expectedTables_.contains(*table))
                            {
                                result_.ResourceLimitReached = true;
                                break;
                            }
                            expectedTables_.insert(*table);
                            AddRoot(*table, {}, true);
                        }
                    }
                }
            }

            ProbeState Read(uintptr_t address, void *buffer, size_t size, bool fresh = false)
            {
                if (size == 0 || !Add(address, size - 1) || !memory_.IsReadable(address, size))
                    return ProbeState::Mismatch;
                const auto read = fresh ? memory_.ReadFreshBytes(address, buffer, size)
                                        : memory_.ReadBytes(address, buffer, size);
                if (!read.Ok())
                {
                    ++result_.ProbeReadFailures;
                    return ProbeState::Unknown;
                }
                return ProbeState::Match;
            }

            ProbeState PoolKnownPrefix(uintptr_t block, const NamePoolFields &fields,
                                       const NameTextCodec &decoder, uint64_t &consumed,
                                       PoolPrefix *observation = nullptr, bool fresh = false)
            {
                consumed = 0;
                if (observation)
                {
                    observation->Snapshot.clear();
                    observation->EntryOffsets.fill(0);
                    observation->Headers.fill(0);
                    observation->Names.fill(std::string{});
                }
                std::set<std::string> names;
                for (size_t index = 0; index < kKnownSamples; ++index)
                {
                    const auto entry = Add(block, consumed);
                    const auto headerAddress = entry ? Add(*entry, static_cast<uint64_t>(fields.HeaderOffset)) : std::nullopt;
                    uint16_t header = 0;
                    if (!headerAddress)
                        return ProbeState::Mismatch;
                    const ProbeState headerRead = Read(*headerAddress, &header, sizeof(header), fresh);
                    if (headerRead != ProbeState::Match)
                        return headerRead;
                    const size_t length = header >> fields.LengthShift;
                    if (length == 0 || length > 1024 || (fields.WideMask != 0 && (header & fields.WideMask) != 0))
                        return ProbeState::Mismatch;
                    const size_t extent = static_cast<size_t>(fields.StringOffset) + length;
                    const size_t stride = static_cast<size_t>(fields.EntryStride);
                    const size_t advance = (extent + stride - 1) / stride * stride;
                    if (advance > kMaxBlockBytes - consumed)
                        return ProbeState::Mismatch;
                    const auto textAddress = Add(*entry, static_cast<uint64_t>(fields.StringOffset));
                    if (!textAddress)
                        return ProbeState::Mismatch;
                    std::vector<uint8_t> bytes(length);
                    const ProbeState textRead = Read(*textAddress, bytes.data(), bytes.size(), fresh);
                    if (textRead != ProbeState::Match)
                        return textRead;
                    if (observation)
                    {
                        observation->EntryOffsets[index] = consumed;
                        observation->Headers[index] = header;
                        const auto *rawHeader = reinterpret_cast<const uint8_t *>(&header);
                        observation->Snapshot.insert(observation->Snapshot.end(), rawHeader, rawHeader + sizeof(header));
                        observation->Snapshot.insert(observation->Snapshot.end(), bytes.begin(), bytes.end());
                    }
                    if (!decoder.Apply(bytes.data(), bytes.size(), length, false))
                        return ProbeState::Mismatch;
                    const std::string text(bytes.begin(), bytes.end());
                    if ((index == 0 && text != "None") || !KnownName(text) || !names.insert(text).second)
                        return ProbeState::Mismatch;
                    if (observation)
                        observation->Names[index] = text;
                    consumed += advance;
                }
                return ProbeState::Match;
            }

            Anchor InspectAnchor(uintptr_t firstBlock)
            {
                const auto cached = anchors_.find(firstBlock);
                if (cached != anchors_.end())
                    return cached->second;
                Anchor anchor;
                const Probe probe = ReadProbe(memory_, firstBlock);
                if (probe.State == ProbeState::Unknown)
                {
                    ++result_.ProbeReadFailures;
                    anchor.Unknown = true;
                    return anchor;
                }
                const auto tryPool = [&](const NamePoolFields &fields, bool codeShape, uintptr_t sourceTable = 0,
                                         size_t codeShapeId = 0)
                {
                    uint16_t header = 0;
                    if (fields.HeaderOffset < 0 || fields.HeaderOffset > 64 || fields.StringOffset < fields.HeaderOffset + 2 ||
                        fields.StringOffset > 128 || fields.LengthShift < 1 || fields.LengthShift > 15 ||
                        fields.EntryStride < 1 || fields.EntryStride > 64 ||
                        !probe.At(static_cast<size_t>(fields.HeaderOffset), header))
                        return;
                    const size_t textOffset = static_cast<size_t>(fields.StringOffset);
                    if ((header >> fields.LengthShift) != 4 || (fields.WideMask != 0 && (header & fields.WideMask) != 0) ||
                        textOffset > probe.Size || probe.Size - textOffset < 4)
                        return;
                    for (const auto &decoder : NoneDecoders(probe.Bytes.data() + textOffset))
                    {
                        uint64_t bytes = 0;
                        PoolPrefix prefix;
                        prefix.Fields = fields;
                        prefix.Decoder = decoder;
                        prefix.CodeShape = codeShape;
                        prefix.SourceTable = sourceTable;
                        prefix.CodeShapeId = codeShapeId;
                        prefix.Strides.insert(fields.EntryStride);
                        const ProbeState state = PoolKnownPrefix(firstBlock, fields, decoder, bytes, &prefix);
                        prefix.Bytes = bytes;
                        // 未成立的组合不会使根失效，已确认前缀在 Finish 中逐字节复核
                        if (state == ProbeState::Match)
                        {
                            const auto sameObservation = std::find_if(anchor.Pools.begin(), anchor.Pools.end(),
                                                                      [&](const PoolPrefix &value)
                                                                      {
                                                                          return value.CodeShape == codeShape &&
                                                                                 SamePoolObservation(value, prefix) &&
                                                                                 (!codeShape || (value.Fields == prefix.Fields &&
                                                                                                 value.SourceTable == prefix.SourceTable &&
                                                                                                 value.CodeShapeId == prefix.CodeShapeId));
                                                                      });
                            if (sameObservation != anchor.Pools.end())
                            {
                                sameObservation->Strides.insert(fields.EntryStride);
                                continue;
                            }
                            if (anchor.Pools.size() >= options_.MaxCandidates)
                            {
                                result_.ResourceLimitReached = true;
                                return;
                            }
                            anchor.Pools.push_back(std::move(prefix));
                            ++result_.StrongPoolPrefixes;
                        }
                    }
                };
                for (const PoolShape &shape : poolShapes_)
                    tryPool(shape.Fields, true, shape.TableAddress, shape.CodeShapeId);
                for (int32_t text = 2; text <= 128 && !memory_.Stopped(); text += 2)
                {
                    if (static_cast<size_t>(text + 4) > probe.Size || NoneDecoders(probe.Bytes.data() + text).empty())
                        continue;
                    for (int32_t header = 0; header <= 64 && header + 2 <= text; header += 2)
                    {
                        uint16_t raw = 0;
                        if (!probe.At(static_cast<size_t>(header), raw))
                            continue;
                        for (int32_t shift = 1; shift <= 15; ++shift)
                        {
                            if ((raw >> shift) != 4)
                                continue;
                            for (int32_t stride = 1; stride <= 64; stride *= 2)
                            {
                                NamePoolFields fields;
                                fields.BlocksOffset = 0;
                                fields.BlocksBit = -1;
                                fields.EntryStride = stride;
                                fields.HeaderOffset = header;
                                fields.StringOffset = text;
                                fields.LengthShift = shift;
                                fields.WideMask = 0;
                                tryPool(fields, false);
                            }
                        }
                    }
                }
                uintptr_t entry = 0;
                if (probe.At(0, entry) && ReadablePointer(entry))
                {
                    const auto found = entryAnchors_.find(entry);
                    if (found != entryAnchors_.end())
                        anchor.StringOffsets = found->second;
                    else
                    {
                        const Probe text = ReadProbe(memory_, entry);
                        if (text.State == ProbeState::Unknown)
                        {
                            ++result_.ProbeReadFailures;
                            anchor.Unknown = true;
                        }
                        else
                        {
                            for (size_t offset = 4; offset <= 128 && offset + 5 <= text.Size; offset += 2)
                            {
                                if (text.Bytes[offset + 4] == 0 && !NoneDecoders(text.Bytes.data() + offset).empty())
                                    anchor.StringOffsets.push_back(static_cast<int32_t>(offset));
                            }
                            if (entryAnchors_.size() < options_.MaxCachedAnchors)
                                entryAnchors_.emplace(entry, anchor.StringOffsets);
                        }
                    }
                    if (!anchor.StringOffsets.empty())
                        anchor.Entry0 = entry;
                }
                if (!anchor.Unknown && anchors_.size() < options_.MaxCachedAnchors)
                    anchors_.emplace(firstBlock, anchor);
                return anchor;
            }

            void InspectTable(uintptr_t address, uintptr_t firstBlock, const Path &path, bool explicitTable)
            {
                const auto found = tableMap_.find(address);
                if (found != tableMap_.end())
                {
                    Table &table = tables_[found->second];
                    table.Explicit = table.Explicit || explicitTable;
                    if (table.FirstBlock != firstBlock)
                    {
                        result_.ValidationIncomplete = true;
                        return;
                    }
                    AddReference(table.Refs, path);
                    return;
                }
                const Anchor anchor = InspectAnchor(firstBlock);
                if (anchor.Unknown && explicitTable)
                {
                    ++result_.CandidateReadFailures;
                    result_.ValidationIncomplete = true;
                }
                if (anchor.Pools.empty() && anchor.Entry0 == 0)
                    return;
                if (tables_.size() >= options_.MaxPointerRoots)
                {
                    result_.ResourceLimitReached = true;
                    return;
                }
                Table table;
                table.Address = address;
                table.FirstBlock = firstBlock;
                table.Explicit = explicitTable;
                AddReference(table.Refs, path);
                const size_t tableIndex = tables_.size();
                tableMap_.emplace(address, tableIndex);
                tables_.push_back(std::move(table));
                ++result_.Tables;
                for (const PoolPrefix &prefix : anchor.Pools)
                {
                    if (prefix.CodeShape && prefix.SourceTable != 0 && prefix.SourceTable != address)
                    {
                        ++result_.CodePoolTableJoinMismatches;
                        continue;
                    }
                    if (prefix.CodeShape)
                    {
                        if (prefix.SourceTable == 0)
                        {
                            ++result_.CodePoolTableShapeJoinMatches;
                            NameStoreContract contract;
                            contract.Root = address;
                            contract.Family = NameStoreFamily::Pool;
                            contract.NamePool = prefix.Fields;
                            contract.NamePool.BlocksBit = -1;
                            contract.NamePool.WideMask = 0;
                            const auto shape = std::find_if(poolShapes_.begin(), poolShapes_.end(),
                                                            [&](const PoolShape &value)
                                                            {
                                                                return value.TableAddress == 0 &&
                                                                       value.Fields == prefix.Fields &&
                                                                       value.CodeShapeId == prefix.CodeShapeId;
                                                            });
                            if (shape != poolShapes_.end())
                                AppendEvidence(contract.Evidence, shape->Evidence);
                            contract.Evidence.push_back({EvidenceKind::DataTable, address, table.FirstBlock});
                            contract.Evidence.push_back(
                                {EvidenceKind::CodeDataTableShapeWitness, address, table.FirstBlock});
                            TryCandidate(std::move(contract), tableIndex, prefix.Bytes, &prefix);
                            continue;
                        }
                        else
                            ++result_.CodePoolTableJoinMatches;
                        NameStoreContract contract;
                        contract.Root = address;
                        contract.Family = NameStoreFamily::Pool;
                        contract.NamePool = prefix.Fields;
                        const auto shape = std::find_if(poolShapes_.begin(), poolShapes_.end(),
                                                        [&](const PoolShape &value)
                                                        {
                                                            return value.TableAddress == prefix.SourceTable &&
                                                                   value.Fields == prefix.Fields &&
                                                                   value.CodeShapeId == prefix.CodeShapeId;
                                                        });
                        if (shape != poolShapes_.end())
                            AppendEvidence(contract.Evidence, shape->Evidence);
                        contract.Evidence.push_back({EvidenceKind::DataTable, address, table.FirstBlock});
                        contract.Evidence.push_back({EvidenceKind::CodeDataTableWitness, address, table.FirstBlock});
                        TryCandidate(std::move(contract), tableIndex, prefix.Bytes, &prefix);
                        continue;
                    }

                    const bool coveredByRootlessCodeShape = std::any_of(
                        anchor.Pools.begin(), anchor.Pools.end(), [&](const PoolPrefix &codePrefix)
                        { return codePrefix.CodeShape && codePrefix.SourceTable == 0 &&
                                 codePrefix.Fields.EntryStride == prefix.Fields.EntryStride &&
                                 codePrefix.Fields.HeaderOffset == prefix.Fields.HeaderOffset &&
                                 codePrefix.Fields.StringOffset == prefix.Fields.StringOffset &&
                                 codePrefix.Fields.LengthShift == prefix.Fields.LengthShift &&
                                 codePrefix.Decoder.Family == prefix.Decoder.Family &&
                                 codePrefix.Decoder.Key == prefix.Decoder.Key &&
                                 SamePoolObservation(codePrefix, prefix); });
                    if (coveredByRootlessCodeShape)
                    {
                        ++result_.CodePoolShapeShadowedGenericCandidates;
                        continue;
                    }
                    const bool duplicateShapeCandidate = std::any_of(
                        candidates_.begin(), candidates_.end(), [&](const Candidate &candidate)
                        { return candidate.TableIndex == tableIndex && candidate.Prefix &&
                                 candidate.Contract.NamePool.EntryStride == prefix.Fields.EntryStride &&
                                 std::any_of(candidate.Contract.Evidence.begin(), candidate.Contract.Evidence.end(),
                                             [&](const EvidenceStep &step)
                                             {
                                                 return step.Kind == EvidenceKind::CodeDataTableShapeWitness &&
                                                        step.Site == address && step.Value == table.FirstBlock;
                                             }) &&
                                 SamePoolObservation(*candidate.Prefix, prefix); });
                    if (duplicateShapeCandidate)
                    {
                        ++result_.CodePoolShapeDuplicateCandidates;
                        continue;
                    }

                    // 窄字符前缀没有跨块 ID 或宽字符标志的正向见证，保留未解析字段
                    NameStoreContract contract;
                    contract.Root = address;
                    contract.Family = NameStoreFamily::Pool;
                    contract.NamePool = prefix.Fields;
                    contract.Evidence.push_back({EvidenceKind::HeaderLoad, table.FirstBlock,
                                                 static_cast<uint64_t>(prefix.Fields.HeaderOffset)});
                    contract.Evidence.push_back({EvidenceKind::TextOffset, table.FirstBlock,
                                                 static_cast<uint64_t>(prefix.Fields.StringOffset)});
                    TryCandidate(std::move(contract), tableIndex, prefix.Bytes, &prefix);
                }
                if (anchor.Entry0 != 0)
                    InferArray(tableIndex, anchor);
            }

            ProbeState ReadArrayText(uintptr_t entry, int32_t textOffset, bool wide,
                                     const NameTextCodec &decoder, std::string *narrow = nullptr)
            {
                const size_t width = wide ? 2 : 1;
                std::vector<uint8_t> text;
                text.reserve(64);
                const auto stringAddress = Add(entry, static_cast<uint64_t>(textOffset));
                if (!stringAddress)
                    return ProbeState::Mismatch;
                for (size_t offset = 0; offset < 1024 * width;)
                {
                    const auto address = Add(*stringAddress, offset);
                    if (!address)
                        return ProbeState::Mismatch;
                    size_t want = std::min<size_t>(64, 1024 * width - offset);
                    while (want >= width && !memory_.IsReadable(*address, want))
                        want = (want / 2) / width * width;
                    if (want < width)
                        return ProbeState::Mismatch;
                    std::array<uint8_t, 64> bytes{};
                    const ProbeState state = Read(*address, bytes.data(), want);
                    if (state != ProbeState::Match)
                        return state;
                    for (size_t position = 0; position < want; position += width)
                    {
                        if (bytes[position] == 0 && (!wide || bytes[position + 1] == 0))
                        {
                            const size_t length = text.size() / width;
                            if (!decoder.Apply(text.data(), text.size(), length, wide) || !Printable(text, wide))
                                return ProbeState::Mismatch;
                            if (narrow && !wide)
                                narrow->assign(text.begin(), text.end());
                            return ProbeState::Match;
                        }
                        text.insert(text.end(), bytes.begin() + position, bytes.begin() + position + width);
                    }
                    offset += want;
                }
                return ProbeState::Mismatch;
            }

            struct ShiftMeasurement
            {
                ProbeState State = ProbeState::Unresolved;
                int32_t Shift = -1;
                uintptr_t FirstWitness = 0;
                uintptr_t SecondWitness = 0;
            };

            ShiftMeasurement MeasureChunkShift(uintptr_t table, int32_t stride, int32_t indexOffset,
                                               int32_t textOffset, const NameTextCodec &decoder)
            {
                ShiftMeasurement measurement;
                for (uint64_t chunkIndex = 1; chunkIndex < 8 && !memory_.Stopped(); ++chunkIndex)
                {
                    const auto chunkSlot = Add(table, chunkIndex * sizeof(uintptr_t));
                    uintptr_t chunk = 0;
                    if (!chunkSlot)
                        return {ProbeState::Mismatch, -1};
                    const ProbeState chunkRead = Read(*chunkSlot, &chunk, sizeof(chunk));
                    if (chunkRead != ProbeState::Match)
                        return {chunkRead, -1};
                    if (chunk == 0)
                        break;
                    if (!ReadablePointer(chunk))
                        return {ProbeState::Mismatch, -1};
                    size_t witnesses = 0;
                    int32_t derived = -1;
                    uintptr_t firstWitness = 0;
                    for (size_t within = 0; within < kArraySamples && !memory_.Stopped(); ++within)
                    {
                        const auto slot = Add(chunk, within * static_cast<uint64_t>(stride));
                        uintptr_t entry = 0;
                        if (!slot)
                            return {ProbeState::Mismatch, -1};
                        const ProbeState entryRead = Read(*slot, &entry, sizeof(entry));
                        if (entryRead != ProbeState::Match)
                            return {entryRead, -1};
                        if (entry == 0)
                            continue;
                        const auto index = Add(entry, static_cast<uint64_t>(indexOffset));
                        uint32_t raw = 0;
                        if (!index || !ReadablePointer(entry))
                            return {ProbeState::Mismatch, -1};
                        const ProbeState indexRead = Read(*index, &raw, sizeof(raw));
                        if (indexRead != ProbeState::Match)
                            return {indexRead, -1};
                        const uint64_t reported = raw >> 1;
                        if (reported < within || (reported - within) % chunkIndex != 0)
                            return {ProbeState::Mismatch, -1};
                        const uint64_t elements = (reported - within) / chunkIndex;
                        if (!std::has_single_bit(elements))
                            return {ProbeState::Mismatch, -1};
                        const int32_t shift = static_cast<int32_t>(std::countr_zero(elements));
                        if (shift < 8 || shift > 24 || (derived >= 0 && derived != shift))
                            return {ProbeState::Mismatch, -1};
                        const ProbeState text = ReadArrayText(entry, textOffset, (raw & 1u) != 0, decoder);
                        if (text != ProbeState::Match)
                            return {text, -1};
                        derived = shift;
                        if (witnesses == 0)
                            firstWitness = *index;
                        if (++witnesses >= 2)
                            return {ProbeState::Match, derived, firstWitness, *index};
                    }
                }
                return measurement;
            }

            void InferArray(size_t tableIndex, const Anchor &anchor)
            {
                const uintptr_t chunk = tables_[tableIndex].FirstBlock;
                const Probe first = ReadProbe(memory_, anchor.Entry0);
                if (first.State == ProbeState::Unknown)
                {
                    ++result_.ProbeReadFailures;
                    if (tables_[tableIndex].Explicit)
                    {
                        ++result_.CandidateReadFailures;
                        result_.ValidationIncomplete = true;
                    }
                    return;
                }
                for (int32_t stride = static_cast<int32_t>(sizeof(uintptr_t)); stride <= 64 && !memory_.Stopped();
                     stride += static_cast<int32_t>(sizeof(uintptr_t)))
                {
                    std::array<uintptr_t, kArraySamples> entries{};
                    bool readable = true;
                    for (size_t sample = 0; sample < entries.size(); ++sample)
                    {
                        const auto slot = Add(chunk, sample * static_cast<uint64_t>(stride));
                        if (!slot || Read(*slot, &entries[sample], sizeof(uintptr_t)) != ProbeState::Match ||
                            !ReadablePointer(entries[sample]))
                        {
                            readable = false;
                            break;
                        }
                    }
                    if (!readable)
                        continue;
                    for (int32_t indexOffset = 0; indexOffset <= 64 && !memory_.Stopped(); indexOffset += 4)
                    {
                        if (std::none_of(anchor.StringOffsets.begin(), anchor.StringOffsets.end(),
                                         [&](int32_t offset)
                                         { return offset >= indexOffset + 4; }))
                            continue;
                        uint32_t raw0 = UINT32_MAX;
                        if (!first.At(static_cast<size_t>(indexOffset), raw0) || raw0 != 0)
                            continue;
                        std::array<uint32_t, kArraySamples> indices{};
                        bool consistent = true;
                        for (size_t sample = 1; sample < entries.size(); ++sample)
                        {
                            const auto address = Add(entries[sample], static_cast<uint64_t>(indexOffset));
                            if (!address || Read(*address, &indices[sample], sizeof(uint32_t)) != ProbeState::Match ||
                                (indices[sample] >> 1) != sample)
                            {
                                consistent = false;
                                break;
                            }
                        }
                        if (!consistent)
                            continue;
                        for (const int32_t textOffset : anchor.StringOffsets)
                        {
                            if (textOffset < indexOffset + 4 || static_cast<size_t>(textOffset + 4) > first.Size)
                                continue;
                            for (const auto &decoder : NoneDecoders(first.Bytes.data() + textOffset))
                            {
                                NameStoreContract unresolved;
                                unresolved.Root = tables_[tableIndex].Address;
                                unresolved.Family = NameStoreFamily::Array;
                                unresolved.NameArray = {0, -1, stride, indexOffset, textOffset};
                                std::set<std::string> known;
                                bool textConsistent = true;
                                for (size_t sample = 0; sample < entries.size(); ++sample)
                                {
                                    std::string text;
                                    const ProbeState state = ReadArrayText(entries[sample], textOffset,
                                                                           (indices[sample] & 1u) != 0, decoder, &text);
                                    if (state != ProbeState::Match || (sample == 0 && text != "None"))
                                    {
                                        if (state == ProbeState::Unknown &&
                                            (known.size() >= kKnownSamples || tables_[tableIndex].Explicit))
                                            QueueUnresolved(unresolved, tableIndex, true);
                                        textConsistent = false;
                                        break;
                                    }
                                    if (KnownName(text))
                                        known.insert(text);
                                }
                                if (!textConsistent || known.size() < kKnownSamples)
                                    continue;
                                ++result_.StrongArrayPrefixes;
                                const ShiftMeasurement measured = MeasureChunkShift(tables_[tableIndex].Address, stride,
                                                                                    indexOffset, textOffset, decoder);
                                if (measured.State == ProbeState::Mismatch)
                                {
                                    ++result_.RejectedCandidates;
                                    RecordRoot(tableIndex, NameStoreFamily::Array, "array-table-contradicted");
                                    continue;
                                }
                                std::set<int32_t> shifts;
                                if (measured.State == ProbeState::Match)
                                    shifts.insert(measured.Shift);
                                // 代码形状只提供候选，当前数据未测出 chunk 大小时，只有已验证几何可以作为布局依据
                                size_t codeShapes = 0;
                                for (const auto &code : code_)
                                {
                                    if (codeShapes++ >= options_.MaxCandidates)
                                        break;
                                    if (code.State == ContractState::Validated &&
                                        code.Family == NameStoreFamily::Array && code.NameArray.Complete() &&
                                        code.NameArray.SlotStride == stride && code.NameArray.EntryIndexOffset == indexOffset &&
                                        code.NameArray.StringOffset == textOffset)
                                        shifts.insert(code.NameArray.ChunkShift);
                                }
                                if (shifts.empty() || stride != static_cast<int32_t>(sizeof(uintptr_t)) || decoder.RequiresLength())
                                {
                                    QueueUnresolved(std::move(unresolved), tableIndex, measured.State == ProbeState::Unknown);
                                    continue;
                                }
                                for (const int32_t shift : shifts)
                                {
                                    NameStoreContract contract;
                                    contract.Root = tables_[tableIndex].Address;
                                    contract.Family = NameStoreFamily::Array;
                                    contract.NameArray = {0, shift, stride, indexOffset, textOffset};
                                    size_t evidenceShapes = 0;
                                    for (const auto &code : code_)
                                    {
                                        if (evidenceShapes++ >= options_.MaxCandidates)
                                            break;
                                        NameArrayFields fields = code.NameArray;
                                        fields.ChunksOffset = 0;
                                        if (code.Family == NameStoreFamily::Array && fields == contract.NameArray)
                                            AppendEvidence(contract.Evidence, code.Evidence);
                                    }
                                    if (measured.State == ProbeState::Match && measured.Shift == shift)
                                    {
                                        contract.Evidence.push_back({EvidenceKind::Shift, measured.FirstWitness, static_cast<uint64_t>(shift)});
                                        contract.Evidence.push_back({EvidenceKind::Shift, measured.SecondWitness, static_cast<uint64_t>(shift)});
                                    }
                                    TryCandidate(std::move(contract), tableIndex, 0);
                                }
                            }
                        }
                    }
                }
            }

            Geometry PoolGeometry(uintptr_t table, uintptr_t block0, const NamePoolFields &fields,
                                  uint64_t prefixBytes, const NameValidation *validation = nullptr)
            {
                Geometry geometry;
                const bool knownSize = fields.BlocksBit >= 1 && fields.BlocksBit <= 24;
                const uint64_t extent = knownSize ? (uint64_t{1} << fields.BlocksBit) * fields.EntryStride : 0;
                if (extent > kMaxBlockBytes)
                {
                    geometry.State = ProbeState::Mismatch;
                    return geometry;
                }
                geometry.Extent = extent;
                uint32_t current = 0;
                uint32_t cursor = 0;
                bool boundary = false;
                const auto currentAddress = AddSigned(table, validation ? validation->CurrentBlockOffset : -8);
                const auto cursorAddress = AddSigned(table, validation ? validation->ByteCursorOffset : -4);
                if (currentAddress && cursorAddress)
                {
                    const ProbeState a = Read(*currentAddress, &current, sizeof(current), true);
                    const ProbeState b = Read(*cursorAddress, &cursor, sizeof(cursor), true);
                    if (validation && (a != ProbeState::Match || b != ProbeState::Match))
                    {
                        geometry.State = a == ProbeState::Unknown || b == ProbeState::Unknown
                                             ? ProbeState::Unknown
                                             : ProbeState::Mismatch;
                        return geometry;
                    }
                    const uint64_t blockIndexLimit = knownSize ? uint64_t{1} << (31 - fields.BlocksBit)
                                                               : uint64_t{1} << 31;
                    boundary = a == ProbeState::Match && b == ProbeState::Match &&
                               current < blockIndexLimit && cursor <= (knownSize ? extent : kMaxBlockBytes) &&
                               cursor % static_cast<uint32_t>(fields.EntryStride) == 0 &&
                               (current != 0 || cursor >= prefixBytes);
                    if (validation && (!boundary || current != validation->CurrentBlock || cursor != validation->ByteCursor))
                    {
                        geometry.State = ProbeState::Unknown;
                        return geometry;
                    }
                    if (boundary)
                    {
                        geometry.BoundaryReadable = true;
                        geometry.CurrentBlock = current;
                        geometry.ByteCursor = cursor;
                        geometry.CurrentBlockOffset = validation ? validation->CurrentBlockOffset : -8;
                        geometry.ByteCursorOffset = validation ? validation->ByteCursorOffset : -4;
                    }
                }
                const uint64_t count = boundary ? static_cast<uint64_t>(current) + 1 : 2;
                if (count > options_.MaxGeometryBlocks)
                {
                    result_.ResourceLimitReached = true;
                    geometry.State = ProbeState::Unknown;
                    return geometry;
                }
                std::map<uintptr_t, uintptr_t> spans;
                for (uint64_t index = 0; index < count && !memory_.Stopped(); ++index)
                {
                    const auto slot = Add(table, index * sizeof(uintptr_t));
                    uintptr_t block = 0;
                    if (!slot)
                    {
                        geometry.State = ProbeState::Mismatch;
                        return geometry;
                    }
                    const ProbeState state = Read(*slot, &block, sizeof(block), validation != nullptr);
                    if (state != ProbeState::Match)
                    {
                        geometry.State = (!boundary && state == ProbeState::Mismatch) ? ProbeState::Unresolved : state;
                        return geometry;
                    }
                    if (!boundary && index != 0 && block == 0)
                        break;
                    if (index == 0 && block != block0)
                    {
                        geometry.State = ProbeState::Unknown;
                        return geometry;
                    }
                    if (!ReadablePointer(block))
                    {
                        geometry.State = boundary ? ProbeState::Mismatch : ProbeState::Unresolved;
                        return geometry;
                    }
                    const uint64_t span = knownSize ? extent : (boundary ? std::max<uint64_t>(prefixBytes, cursor) : prefixBytes);
                    const auto end = Add(block, span);
                    if (!end)
                    {
                        geometry.State = boundary ? ProbeState::Mismatch : ProbeState::Unresolved;
                        return geometry;
                    }
                    const auto next = spans.lower_bound(block);
                    if ((next != spans.end() && *end > next->first) ||
                        (next != spans.begin() && std::prev(next)->second > block))
                    {
                        geometry.State = boundary ? ProbeState::Mismatch : ProbeState::Unresolved;
                        return geometry;
                    }
                    spans.emplace(block, *end);
                    geometry.Blocks.push_back(block);
                }
                if (memory_.Stopped() || (boundary && geometry.Blocks.size() != count))
                    geometry.State = ProbeState::Unknown;
                else
                    geometry.State = boundary || geometry.Blocks.size() >= 2 ? ProbeState::Match : ProbeState::Unresolved;
                return geometry;
            }

            void RecordRoot(size_t tableIndex, NameStoreFamily family, std::string outcome)
            {
                if (result_.Roots.size() >= options_.MaxEvidence)
                    return;
                const Table &table = tables_[tableIndex];
                const Path *path = table.Refs.Paths.empty() ? nullptr : &table.Refs.Paths.front();
                result_.Roots.push_back({path && !path->empty() ? path->front().first : table.Address,
                                         table.Address, table.FirstBlock, family, std::move(outcome)});
            }

            ProbeState StableReference(const References &refs, Path &selected)
            {
                bool unknown = refs.Truncated;
                for (const auto &path : refs.Paths)
                {
                    bool stable = true;
                    bool unreadable = false;
                    for (const auto &[slot, expected] : path)
                    {
                        uintptr_t pointer = 0;
                        if (!memory_.ReadFreshBytes(slot, &pointer, sizeof(pointer)).Ok())
                        {
                            ++result_.ReferenceReadFailures;
                            unreadable = true;
                            stable = false;
                            break;
                        }
                        if (pointer != expected)
                        {
                            ++result_.DiscardedReferences;
                            stable = false;
                            break;
                        }
                    }
                    unknown = unknown || unreadable;
                    if (stable && !memory_.Changed())
                    {
                        selected = path;
                        return ProbeState::Match;
                    }
                }
                return unknown ? ProbeState::Unknown : ProbeState::Mismatch;
            }

            bool ValidationUnknown(const NameValidation &validation) const
            {
                return validation.RequiredReadFailed || validation.ReadBudgetExhausted ||
                       validation.AddressSpaceChanged || validation.SnapshotChanged || validation.ResourceLimitReached;
            }

            void QueueUnresolved(NameStoreContract contract, size_t tableIndex, bool unknown)
            {
                const CandidateKey key = Key(contract);
                if (candidateKeys_.contains(key))
                    return;
                if (candidateKeys_.size() >= options_.MaxCandidates)
                {
                    result_.ResourceLimitReached = true;
                    return;
                }
                candidateKeys_.insert(key);
                Candidate candidate;
                candidate.Contract = std::move(contract);
                candidate.TableIndex = tableIndex;
                candidate.Unresolved = true;
                candidate.Incomplete = unknown;
                candidates_.push_back(std::move(candidate));
            }

            void TryCandidate(NameStoreContract contract, size_t tableIndex, uint64_t prefixBytes,
                              const PoolPrefix *poolPrefix = nullptr)
            {
                const CandidateKey key = Key(contract);
                if (memory_.Stopped() || candidateKeys_.contains(key))
                    return;
                Candidate candidate;
                candidate.Contract = std::move(contract);
                candidate.TableIndex = tableIndex;
                candidate.PrefixBytes = prefixBytes;
                if (poolPrefix)
                {
                    candidate.Prefix = *poolPrefix;
                    candidate.UnresolvedReason = "pool-block-id-and-wide-mask-witnesses-unavailable";
                }
                const Table &table = tables_[tableIndex];
                if (candidate.Contract.Family == NameStoreFamily::Pool)
                {
                    candidate.Storage = PoolGeometry(table.Address, table.FirstBlock, candidate.Contract.NamePool, prefixBytes);
                    if (candidate.Storage.State == ProbeState::Mismatch)
                    {
                        ++result_.RejectedCandidates;
                        ++result_.RejectedPoolAliases;
                        RecordRoot(tableIndex, NameStoreFamily::Pool, "pool-table-contradicted");
                        return;
                    }
                }
                if (candidateKeys_.size() >= options_.MaxCandidates)
                {
                    result_.ResourceLimitReached = true;
                    return;
                }
                candidateKeys_.insert(key);
                if (!candidate.Contract.Complete())
                {
                    candidate.Unresolved = candidate.Contract.Family == NameStoreFamily::Array ||
                                           candidate.Storage.State == ProbeState::Match || candidate.Prefix.has_value();
                    candidate.Incomplete = candidate.Storage.State == ProbeState::Unknown;
                    candidates_.push_back(std::move(candidate));
                    return;
                }
                candidate.StrongShape = candidate.Contract.Family == NameStoreFamily::Array ||
                                        candidate.Storage.State == ProbeState::Match || table.Explicit;
                NameValidationOptions validationOptions;
                validationOptions.MaxPublishedBlocks = options_.MaxGeometryBlocks;
                candidate.Validation = ValidateNameStoreAt(memory_, candidate.Contract, table.Address, 0, validationOptions);
                candidate.Accepted = candidate.Validation.IsBindable() && candidate.Validation.Block0 == table.FirstBlock;
                candidate.Incomplete = ValidationUnknown(candidate.Validation);
                candidate.Unresolved = candidate.Validation.IsValidated() && !candidate.Validation.IsBindable();
                if (candidate.Accepted && candidate.Contract.Family == NameStoreFamily::Pool)
                {
                    candidate.Storage = PoolGeometry(table.Address, table.FirstBlock, candidate.Contract.NamePool,
                                                     prefixBytes, &candidate.Validation);
                    candidate.Accepted = candidate.Storage.State == ProbeState::Match;
                    candidate.Incomplete = candidate.Incomplete || candidate.Storage.State == ProbeState::Unknown;
                }
                if (!candidate.Accepted && !candidate.Incomplete && !candidate.Unresolved)
                {
                    ++result_.RejectedCandidates;
                    RecordRoot(tableIndex, candidate.Contract.Family, candidate.Validation.Failure);
                    return;
                }
                candidates_.push_back(std::move(candidate));
            }

            NameStoreScanResult Finish()
            {
                for (size_t index = 0; index < candidates_.size();)
                {
                    Candidate &candidate = candidates_[index];
                    if (!candidate.Prefix || candidate.Prefix->CodeShape)
                    {
                        ++index;
                        continue;
                    }
                    const bool hasRootlessCodeShape = std::any_of(
                        candidates_.begin(), candidates_.end(), [&](const Candidate &codeCandidate)
                        { return codeCandidate.TableIndex == candidate.TableIndex && codeCandidate.Prefix &&
                                 codeCandidate.Prefix->CodeShape && codeCandidate.Prefix->SourceTable == 0 &&
                                 codeCandidate.Prefix->Fields.EntryStride == candidate.Prefix->Fields.EntryStride &&
                                 codeCandidate.Prefix->Fields.HeaderOffset == candidate.Prefix->Fields.HeaderOffset &&
                                 codeCandidate.Prefix->Fields.StringOffset == candidate.Prefix->Fields.StringOffset &&
                                 codeCandidate.Prefix->Fields.LengthShift == candidate.Prefix->Fields.LengthShift &&
                                 codeCandidate.Prefix->Decoder.Family == candidate.Prefix->Decoder.Family &&
                                 codeCandidate.Prefix->Decoder.Key == candidate.Prefix->Decoder.Key &&
                                 SamePoolObservation(*codeCandidate.Prefix, *candidate.Prefix); });
                    if (!hasRootlessCodeShape)
                    {
                        ++index;
                        continue;
                    }
                    ++result_.CodePoolShapeDuplicateCandidates;
                    if (candidateKeys_.erase(Key(candidate.Contract)) == 0)
                    {
                        ++index;
                        continue;
                    }
                    candidates_.erase(candidates_.begin() + static_cast<std::ptrdiff_t>(index));
                }
                result_.PointerRoots = roots_.size();
                result_.Candidates = candidateKeys_.size();
                // namespace 义务取决于该表自身的结构证据，不按共享首块合并不同物理表
                for (Candidate &candidate : candidates_)
                {
                    if (!candidate.Accepted)
                        continue;
                    const Table &table = tables_[candidate.TableIndex];
                    NameValidationOptions validationOptions;
                    validationOptions.MaxPublishedBlocks = options_.MaxGeometryBlocks;
                    candidate.Validation = ValidateNameStoreAt(memory_, candidate.Contract, table.Address, 0, validationOptions);
                    candidate.Accepted = candidate.Validation.IsBindable() && candidate.Validation.Block0 == table.FirstBlock;
                    candidate.Incomplete = candidate.Incomplete || ValidationUnknown(candidate.Validation);
                    if (candidate.Accepted && candidate.Contract.Family == NameStoreFamily::Pool)
                    {
                        candidate.Storage = PoolGeometry(table.Address, table.FirstBlock, candidate.Contract.NamePool,
                                                         candidate.PrefixBytes, &candidate.Validation);
                        candidate.Accepted = candidate.Storage.State == ProbeState::Match;
                        candidate.Incomplete = candidate.Incomplete || candidate.Storage.State == ProbeState::Unknown;
                    }
                    if (!candidate.Accepted)
                        candidate.Incomplete = true;
                }
                for (Candidate &candidate : candidates_)
                {
                    if (!candidate.Prefix || candidate.Contract.Complete())
                        continue;
                    PoolPrefix fresh = *candidate.Prefix;
                    uint64_t bytes = 0;
                    const Table &table = tables_[candidate.TableIndex];
                    uintptr_t block0 = 0;
                    if (!memory_.ReadFreshBytes(table.Address, &block0, sizeof(block0)).Ok())
                    {
                        candidate.Incomplete = true;
                        candidate.UnresolvedReason = "pool-block0-slot-unreadable";
                        result_.ValidationIncomplete = true;
                        continue;
                    }
                    if (block0 != table.FirstBlock)
                    {
                        candidate.PrefixContradicted = true;
                        candidate.UnresolvedReason = "pool-block0-slot-changed";
                        result_.ValidationIncomplete = true;
                        continue;
                    }
                    const ProbeState state = PoolKnownPrefix(table.FirstBlock, fresh.Fields, fresh.Decoder,
                                                             bytes, &fresh, true);
                    fresh.Bytes = bytes;
                    if (state != ProbeState::Match || !SamePoolObservation(*candidate.Prefix, fresh))
                    {
                        candidate.Incomplete = state == ProbeState::Unknown;
                        candidate.PrefixContradicted = !candidate.Incomplete;
                        candidate.UnresolvedReason = candidate.Incomplete ? "pool-prefix-unreadable"
                                                                          : "pool-prefix-changed-or-unmapped";
                        result_.ValidationIncomplete = true;
                        continue;
                    }
                    candidate.CoveredObservation = std::any_of(candidates_.begin(), candidates_.end(),
                                                               [&](const Candidate &other)
                                                               {
                                                                   return other.TableIndex == candidate.TableIndex &&
                                                                          other.Accepted && !other.Incomplete && other.Prefix &&
                                                                          SamePoolObservation(*other.Prefix, fresh);
                                                               });
                    if (candidate.CoveredObservation)
                        candidate.Incomplete = false;
                }
                std::vector<size_t> observedPools;
                for (size_t candidateIndex = 0; candidateIndex < candidates_.size(); ++candidateIndex)
                {
                    Candidate &candidate = candidates_[candidateIndex];
                    const Table &table = tables_[candidate.TableIndex];
                    if (candidate.PrefixContradicted)
                    {
                        ++result_.RejectedCandidates;
                        RecordRoot(candidate.TableIndex, NameStoreFamily::Pool, candidate.UnresolvedReason);
                        continue;
                    }
                    const bool strongUnresolved = candidate.Unresolved &&
                                                  (candidate.StrongShape || table.Explicit ||
                                                   candidate.Storage.State == ProbeState::Match ||
                                                   candidate.Storage.Blocks.size() >= 2);
                    Path path;
                    const ProbeState reference = StableReference(table.Refs, path);
                    if (reference == ProbeState::Mismatch)
                    {
                        ++result_.RejectedCandidates;
                        RecordRoot(candidate.TableIndex, candidate.Contract.Family, "references-changed");
                        continue;
                    }
                    if (reference == ProbeState::Unknown)
                        candidate.Incomplete = true;
                    if (candidate.CoveredObservation && !candidate.Incomplete)
                    {
                        RecordRoot(candidate.TableIndex, NameStoreFamily::Pool, "pool-prefix-covered-by-validated-layout");
                        continue;
                    }
                    if (candidate.Unresolved)
                    {
                        if (candidate.Contract.Family == NameStoreFamily::Pool)
                            ++result_.UnresolvedPools;
                        else
                            ++result_.UnresolvedArrays;
                    }
                    if (!candidate.Accepted || candidate.Incomplete)
                    {
                        const bool provisionalPool = candidate.Prefix && !candidate.Contract.Complete() &&
                                                     !candidate.Incomplete && strongUnresolved;
                        result_.ProvisionalPoolWitnessRequired = result_.ProvisionalPoolWitnessRequired ||
                                                                 provisionalPool;
                        result_.ValidationIncomplete = result_.ValidationIncomplete || candidate.Incomplete ||
                                                       (strongUnresolved && !provisionalPool);
                        if (candidate.Incomplete)
                            ++result_.CandidateReadFailures;
                        if (candidate.Prefix && !candidate.Contract.Complete())
                        {
                            for (const auto &[slot, pointer] : path)
                                candidate.Contract.Evidence.push_back({EvidenceKind::DataReference, slot, pointer});
                            observedPools.push_back(candidateIndex);
                            RecordRoot(candidate.TableIndex, NameStoreFamily::Pool, candidate.UnresolvedReason);
                            continue;
                        }
                        RecordRoot(candidate.TableIndex, candidate.Contract.Family,
                                   strongUnresolved ? "layout-or-publication-unresolved" : candidate.Unresolved ? "first-block-only"
                                                                                                                : candidate.Validation.Failure);
                        continue;
                    }
                    ++result_.ValidatedCandidates;
                    if (result_.Contracts.size() >= options_.MaxContracts)
                    {
                        result_.ResourceLimitReached = true;
                        continue;
                    }
                    auto &contract = candidate.Contract;
                    contract.State = ContractState::Validated;
                    if (std::none_of(contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &step)
                                     { return step.Kind == EvidenceKind::DataTable && step.Site == contract.Root &&
                                              step.Value == table.FirstBlock; }))
                        contract.Evidence.push_back({EvidenceKind::DataTable, contract.Root, table.FirstBlock});
                    for (const auto &[slot, pointer] : path)
                        contract.Evidence.push_back({EvidenceKind::DataReference, slot, pointer});
                    candidate.Validation.ContractIndex = result_.Contracts.size();
                    result_.Contracts.push_back(std::move(contract));
                    result_.Validations.push_back(std::move(candidate.Validation));
                    RecordRoot(candidate.TableIndex, result_.Contracts.back().Family, "validated");
                }
                for (const size_t index : observedPools)
                {
                    if (result_.Contracts.size() >= options_.MaxContracts)
                    {
                        result_.ResourceLimitReached = true;
                        break;
                    }
                    Candidate &candidate = candidates_[index];
                    const Table &table = tables_[candidate.TableIndex];
                    auto contract = candidate.Contract;
                    contract.State = ContractState::Observed;
                    if (candidate.Prefix->Strides.size() > 1)
                        contract.NamePool.EntryStride = 0;
                    if (std::none_of(contract.Evidence.begin(), contract.Evidence.end(), [&](const EvidenceStep &step)
                                     { return step.Kind == EvidenceKind::DataTable && step.Site == contract.Root &&
                                              step.Value == table.FirstBlock; }))
                        contract.Evidence.push_back({EvidenceKind::DataTable, contract.Root, table.FirstBlock});
                    NameValidation validation;
                    validation.ContractIndex = result_.Contracts.size();
                    validation.Family = NameStoreFamily::Pool;
                    validation.Root = table.Address;
                    validation.BlocksAddress = table.Address;
                    validation.Block0 = table.FirstBlock;
                    validation.RootUsable = !candidate.Incomplete;
                    validation.CodeDataTableShapeWitness =
                        std::any_of(contract.Evidence.begin(), contract.Evidence.end(), [](const EvidenceStep &step)
                                    { return step.Kind == EvidenceKind::CodeDataTableShapeWitness; });
                    validation.RequiredReadFailed = candidate.Incomplete;
                    validation.Decoder = candidate.Prefix->Decoder;
                    validation.Failure = candidate.UnresolvedReason;
                    validation.FailureDetail = "known_entries=" + std::to_string(kKnownSamples) +
                                               " block_id_witnesses=unmeasured wide_mask_witnesses=unmeasured";
                    if (candidate.Prefix->Strides.size() > 1)
                        validation.FailureDetail += " stride_witnesses=insufficient";
                    if (candidate.Incomplete)
                    {
                        validation.ProvisionalCaptureStatus = ProvisionalPoolCaptureStatus::CandidateIncomplete;
                    }
                    else if (candidate.Storage.Blocks.empty())
                    {
                        validation.ProvisionalCaptureStatus = ProvisionalPoolCaptureStatus::NoBlockSnapshot;
                    }
                    else
                    {
                        NameValidation::PoolObservation observation;
                        observation.Fields = candidate.Prefix->Fields;
                        observation.EntryStrides.assign(candidate.Prefix->Strides.begin(),
                                                        candidate.Prefix->Strides.end());
                        observation.Blocks = candidate.Storage.Blocks;
                        observation.KnownNarrowPrefix.reserve(kKnownSamples);
                        for (size_t sample = 0; sample < kKnownSamples; ++sample)
                        {
                            observation.KnownNarrowPrefix.push_back(
                                {candidate.Prefix->EntryOffsets[sample], candidate.Prefix->Headers[sample],
                                 candidate.Prefix->Names[sample]});
                        }
                        observation.BoundaryReadable = candidate.Storage.BoundaryReadable;
                        observation.CurrentBlock = candidate.Storage.CurrentBlock;
                        observation.ByteCursor = candidate.Storage.ByteCursor;
                        observation.CurrentBlockOffset = candidate.Storage.CurrentBlockOffset;
                        observation.ByteCursorOffset = candidate.Storage.ByteCursorOffset;
                        bool stable = true;
                        for (size_t blockIndex = 0; blockIndex < observation.Blocks.size(); ++blockIndex)
                        {
                            const auto slot = Add(table.Address, blockIndex * sizeof(uintptr_t));
                            uintptr_t block = 0;
                            if (!slot)
                            {
                                validation.ProvisionalCaptureStatus =
                                    ProvisionalPoolCaptureStatus::BlockSlotAddressInvalid;
                                stable = false;
                                break;
                            }
                            if (!memory_.ReadFreshBytes(*slot, &block, sizeof(block)).Ok())
                            {
                                validation.ProvisionalCaptureStatus = memory_.Exhausted()
                                                                          ? ProvisionalPoolCaptureStatus::ReadBudgetExhausted
                                                                          : ProvisionalPoolCaptureStatus::BlockPointerReadFailed;
                                stable = false;
                                break;
                            }
                            if (block != observation.Blocks[blockIndex])
                            {
                                validation.ProvisionalCaptureStatus = ProvisionalPoolCaptureStatus::BlockPointerMismatch;
                                stable = false;
                                break;
                            }
                        }
                        if (stable && observation.BoundaryReadable)
                        {
                            const auto boundary = AddSigned(table.Address, observation.CurrentBlockOffset);
                            std::array<uint32_t, 2> current{};
                            if (!boundary)
                            {
                                validation.ProvisionalCaptureStatus =
                                    ProvisionalPoolCaptureStatus::BoundaryAddressInvalid;
                                stable = false;
                            }
                            else if (!memory_.ReadFreshBytes(*boundary, current.data(), sizeof(current)).Ok())
                            {
                                validation.ProvisionalCaptureStatus = memory_.Exhausted()
                                                                          ? ProvisionalPoolCaptureStatus::ReadBudgetExhausted
                                                                          : ProvisionalPoolCaptureStatus::BoundaryReadFailed;
                                stable = false;
                            }
                            else if (current[0] != observation.CurrentBlock || current[1] != observation.ByteCursor)
                            {
                                validation.ProvisionalCaptureStatus = ProvisionalPoolCaptureStatus::BoundaryMismatch;
                                stable = false;
                            }
                        }
                        validation.ProvisionalCaptureAddressSpaceChanged = memory_.Changed();
                        if (stable && validation.ProvisionalCaptureAddressSpaceChanged)
                        {
                            validation.ProvisionalCaptureStatus = ProvisionalPoolCaptureStatus::AddressSpaceChanged;
                            stable = false;
                        }
                        if (stable)
                        {
                            validation.ProvisionalPool = std::move(observation);
                            validation.ProvisionalCaptureStatus = validation.ProvisionalPool->BoundaryReadable
                                                                      ? ProvisionalPoolCaptureStatus::Captured
                                                                      : ProvisionalPoolCaptureStatus::CapturedWithoutBoundary;
                            result_.ProvisionalPoolWitnessRequired = true;
                        }
                        else
                        {
                            validation.RequiredReadFailed = true;
                            result_.ValidationIncomplete = true;
                        }
                    }
                    result_.Contracts.push_back(std::move(contract));
                    result_.Validations.push_back(std::move(validation));
                }
                if (result_.Contracts.empty())
                {
                    for (const auto &code : code_)
                    {
                        if (result_.Contracts.size() >= options_.MaxContracts)
                        {
                            result_.ResourceLimitReached = true;
                            break;
                        }
                        auto contract = code;
                        contract.State = ContractState::Observed;
                        NameValidation validation;
                        validation.ContractIndex = result_.Contracts.size();
                        validation.Family = contract.Family;
                        validation.Failure = contract.Root == 0 ? "root-unresolved" : "root-not-validated";
                        result_.Contracts.push_back(std::move(contract));
                        result_.Validations.push_back(std::move(validation));
                    }
                }
                result_.AddressSpaceChanged = memory_.Changed();
                result_.Cancelled = memory_.Cancelled();
                result_.ReadOperations = memory_.Operations();
                result_.ReadBytes = memory_.Bytes();
                result_.BudgetExhausted = result_.BudgetExhausted || memory_.Exhausted();
                if (memory_.TerminalError() != memory::ReadError::None && !result_.Cancelled)
                    result_.Error = "memory-source-terminated";
                // 未解析计数器包含弱首块观测，只有高于该阈值的强候选才会被计入 ValidationIncomplete
                result_.ContractsAmbiguous = result_.ValidatedCandidates > 1;
                if (!result_.IsCompleteWithoutProvisionalPoolWitnesses())
                {
                    for (size_t index = 0; index < result_.Contracts.size(); ++index)
                    {
                        result_.Contracts[index].State = ContractState::Observed;
                        result_.Validations[index].EvidenceComplete = false;
                    }
                }
                return std::move(result_);
            }

            const ImageModel &image_;
            ScanMemory memory_;
            std::span<const NameStoreContract> code_;
            std::span<const uintptr_t> hints_;
            NameStoreScanOptions options_;
            NameStoreScanResult result_;
            std::vector<PoolShape> poolShapes_;
            std::vector<Root> roots_;
            std::unordered_map<uintptr_t, size_t> rootMap_;
            std::vector<Table> tables_;
            std::unordered_map<uintptr_t, size_t> tableMap_;
            std::set<uintptr_t> expectedTables_;
            std::set<CandidateKey> candidateKeys_;
            std::unordered_map<uintptr_t, Anchor> anchors_;
            std::unordered_map<uintptr_t, std::vector<int32_t>> entryAnchors_;
            std::vector<Candidate> candidates_;
        };
    } // namespace

    NameStoreScanResult ScanNameStores(const ImageModel &image, std::span<const NameStoreContract> codeContracts,
                                       std::span<const uintptr_t> rootHints, const NameStoreScanOptions &options)
    {
        Scanner scanner(image, codeContracts, rootHints, options);
        return scanner.Run();
    }
} // namespace nextdumper::analysis
