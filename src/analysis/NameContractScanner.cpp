#include "nextdumper/analysis/NameContractScanner.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <unordered_map>
#include <vector>

#include "nextdumper/analysis/CodeRanges.hpp"
#include "nextdumper/analysis/CodeWindow.hpp"

namespace nextdumper::analysis
{
    namespace
    {
        // 分析层按寄存器编号保存角色，上限覆盖 ARM32 的 16 个与 ARM64 的 31 个通用寄存器
        constexpr int kMaxTrackedRegisters = 32;

        enum class RoleKind : uint8_t
        {
            None,
            Input,
            Global,
            BlockIndex,
            BlockSlot,
            BlockPointer,
            EntryIndex,
            Entry,
            Header,
            Length,
            Text,
            ArrayWithin,
            ArrayEntrySlot,
            ArrayEntryPointer,
            ArrayIndexField,
            ArrayText,
        };

        // 只表示常量或实参地址、一次指针读取及两侧固定偏移，复杂表达式保持未知
        struct PointerValue
        {
            uintptr_t Address = 0;
            int Argument = -1;
            int IndexArgument = -1;
            int64_t Offset = 0;
            int64_t ResultOffset = 0;
            uint64_t Scalar = 0;
            bool ScalarKnown = false;
            uint8_t ArgumentShift = 0;
            uint8_t IndexShift = 0;
            bool Dereference = false;
            bool PageBase = false;

            [[nodiscard]] bool Known() const { return Address != 0 || Argument >= 0 || ScalarKnown; }
        };

        struct Role
        {
            RoleKind Kind = RoleKind::None;
            PointerValue Value;
            uint64_t InputId = 0;
            // 输入截断宽度与索引操作宽度分别记录，避免把 X 与 W 视图误认为同一值
            uint8_t InputWidth = 0;
            uint8_t IndexViewWidth = 0;
            bool IndexOriginsMatch = false;
            bool ScalarKnown = false;
            uint64_t Scalar = 0;
            uintptr_t Global = 0;
            bool PageBase = false;

            int32_t BlocksOffset = -1;
            int32_t BlocksBit = -1;
            int32_t EntryStride = 0;
            int64_t EntryIndexOffset = -1;
            int32_t HeaderOffset = 0;
            int32_t StringOffset = 2;
            int32_t LengthShift = 0;
            uint16_t WideMask = 0;

            uint8_t Shift = 0;
            uint8_t AddressShift = 0;
            uint8_t Width = 0;
            uint64_t IdMask = 0;

            uintptr_t GlobalSite = 0;
            uintptr_t ShiftSite = 0;
            uintptr_t BlockSlotSite = 0;
            uintptr_t TableLoadSite = 0;
            uintptr_t EntryIndexSite = 0;
            uintptr_t EntrySite = 0;
            uintptr_t HeaderSite = 0;
            uintptr_t LengthSite = 0;
            uintptr_t TestSite = 0;
            uintptr_t TextSite = 0;
        };

        Role InputRole()
        {
            Role role;
            role.Kind = RoleKind::Input;
            return role;
        }

        void SetIndexWidth(Role &role, const Role &source, uint8_t width)
        {
            role.InputWidth = source.InputWidth == 0 ? width : std::min(source.InputWidth, width);
            role.IndexViewWidth = width;
        }

        bool SameIndexOrigin(const Role &left, const Role &right)
        {
            return left.InputId != 0 && left.InputId == right.InputId && left.InputWidth != 0 &&
                   left.InputWidth == right.InputWidth && left.IndexViewWidth != 0 &&
                   left.IndexViewWidth == right.IndexViewWidth;
        }

        uint64_t SingleBitMask(uint8_t width)
        {
            if (width == 0)
                return 0;
            return width >= 64 ? ~uint64_t{0} : (uint64_t{1} << width) - 1;
        }

        // 无符号地址与有符号偏移相加，溢出即失败
        bool AddOffsetU64(uint64_t base, int64_t offset, uint64_t &result)
        {
            if (offset >= 0)
            {
                const uint64_t value = static_cast<uint64_t>(offset);
                if (value > UINTPTR_MAX || base > UINTPTR_MAX - value)
                    return false;
                result = base + value;
                return true;
            }
            const uint64_t value = static_cast<uint64_t>(-(offset + 1)) + 1;
            if (base < value)
                return false;
            result = base - value;
            return true;
        }

        bool OffsetPointer(PointerValue &value, int64_t offset)
        {
            if (!value.Known())
                return false;
            int64_t &current = value.Dereference ? value.ResultOffset : value.Offset;
            if ((offset > 0 && current > INT64_MAX - offset) ||
                (offset < 0 && current < INT64_MIN - offset))
                return false;
            current += offset;
            return true;
        }

        PointerValue DereferencePointer(PointerValue value, int64_t offset)
        {
            if (value.Dereference || !OffsetPointer(value, offset))
                return {};
            value.Dereference = true;
            value.PageBase = false;
            return value;
        }

        // 按目标指针宽度读出一个指针值，避免在 64 位主机上把 4 字节槽读成 8 字节
        bool ReadPointerSized(const MemoryView &memory, uintptr_t address, uint8_t width, uintptr_t &value)
        {
            if ((width != 4 && width != 8) || address > UINTPTR_MAX - (static_cast<uintptr_t>(width) - 1u) ||
                !memory.IsReadable(address, width))
                return false;
            if (width == 4)
            {
                uint32_t narrow = 0;
                if (!memory.ReadBytes(address, &narrow, sizeof(narrow)).Ok())
                    return false;
                value = static_cast<uintptr_t>(narrow);
                return true;
            }
            uint64_t wide = 0;
            if (!memory.ReadBytes(address, &wide, sizeof(wide)).Ok())
                return false;
            value = static_cast<uintptr_t>(wide);
            return true;
        }

        bool SameChain(const NameStoreContract &left, const NameStoreContract &right)
        {
            if (left.Root != right.Root || left.Family != right.Family)
                return false;
            if (left.Family == NameStoreFamily::Array)
                return left.NameArray == right.NameArray;

            const auto &a = left.NamePool;
            const auto &b = right.NamePool;
            // 零值表示尚未识别，只允许完整观测替换兼容前缀，不拼接互补的部分证据
            return a.BlocksOffset == b.BlocksOffset && a.BlocksBit == b.BlocksBit &&
                   a.EntryStride == b.EntryStride && a.HeaderOffset == b.HeaderOffset &&
                   a.StringOffset == b.StringOffset &&
                   (a.LengthShift == 0 || b.LengthShift == 0 || a.LengthShift == b.LengthShift) &&
                   (a.WideMask == 0 || b.WideMask == 0 || a.WideMask == b.WideMask);
        }

        class Scanner
        {
        public:
            Scanner(const ImageModel &image, const FunctionIndex &functions, const CodeRangeSet &ranges,
                    const NameContractScanOptions &options)
                : image_(image), functions_(functions), ranges_(ranges), options_(options)
            {
            }

            NameContractScanResult Run()
            {
                NameContractScanResult result;
                if (!image_.IsValid())
                {
                    result.Error = "image-invalid";
                    return result;
                }
                if (image_.Module().pointerWidth != 4 && image_.Module().pointerWidth != 8)
                {
                    result.Error = "pointer-width-invalid";
                    return result;
                }

                std::vector<uint64_t> starts;
                if (functions_.IsValid())
                {
                    if (!functions_.CopyStarts(starts, result.Error))
                        return result;
                    std::sort(starts.begin(), starts.end());
                }
                else
                {
                    result.FunctionIndexMissing = true;
                }
                result.RangeEvidenceComplete = ranges_.Complete;
                result.FunctionEvidenceComplete = functions_.IsValid() && functions_.IsComplete();
                result.UntrustedEntries = functions_.UntrustedEntryCount();

                CodeWindow window(image_.Memory());

                for (const CodeRange &range : ranges_.Ranges)
                {
                    if (range.End <= range.Start || range.End > image_.Module().end)
                        continue;
                    if (range.Mode == CodeMode::Data)
                    {
                        ++result.DataRanges;
                        result.DataBytes += range.End - range.Start;
                        continue;
                    }
                    if (range.Conflicted)
                        ++result.ConflictingModeRanges;
                    if (range.Mode == CodeMode::Unknown ||
                        range.ModeConfidence < CodeEvidenceConfidence::Corroborated)
                    {
                        ++result.UnknownModeRanges;
                        result.UnknownModeBytes += range.End - range.Start;
                    }
                    const auto first = std::lower_bound(starts.begin(), starts.end(), range.Start);
                    if (first == starts.end() || *first >= range.End)
                    {
                        ++result.SegmentsWithoutFunctionStart;
                        result.UntrustedEntryBytes += range.End - range.Start;
                    }
                }
                // 元数据的未知函数体不能线性扫成代码，从已确认入口只沿实际 fallthrough 取一个基本块
                for (size_t startIndex = 0; startIndex < starts.size(); ++startIndex)
                {
                    FunctionRange entry;
                    if (!functions_.GetEntry(starts[startIndex], entry) || !entry.CanUseForContract())
                    {
                        ++result.UntrustedEntries;
                        continue;
                    }
                    const auto entryDecoder = CreateInstructionDecoder(image_.Module().architecture, entry.Mode);
                    if (!entryDecoder || entryDecoder->RegisterCount() <= 0 ||
                        entryDecoder->RegisterCount() > kMaxTrackedRegisters || entry.Start > UINTPTR_MAX)
                    {
                        ++result.UntrustedEntries;
                        continue;
                    }
                    const uint64_t end = EntryCodeLimit(entry);
                    if (end <= entry.Start)
                    {
                        ++result.UntrustedEntries;
                        continue;
                    }
                    decoder_ = entryDecoder.get();
                    roles_.assign(static_cast<size_t>(decoder_->RegisterCount()), Role{});
                    pointerWidth_ = image_.Module().pointerWidth;
                    pointerShift_ = pointerWidth_ == 4 ? 2 : 3;
                    ++result.DecodedRanges;
                    ++result.FunctionStarts;
                    ++result.EntryBoundaryResets;
                    uintptr_t address = static_cast<uintptr_t>(entry.Start);
                    const uintptr_t coveredStart = address;
                    const uint32_t stride = decoder_->Stride();
                    const uint32_t maxBytes = decoder_->MaxInstructionBytes();
                    if (address % stride != 0)
                    {
                        ++result.UntrustedEntries;
                        continue;
                    }
                    functionStart_ = address;
                    functionLimit_ = end;
                    functionMode_ = entry.Mode;
                    functionConfidence_ = entry.Confidence;
                    functionEntryTrusted_ = true;
                    ResetRoles();
                    while (address < end)
                    {
                        if (result.Instructions >= options_.MaxInstructions)
                        {
                            result.BudgetExhausted = true;
                            break;
                        }
                        const size_t available = static_cast<size_t>(std::min<uint64_t>(maxBytes, end - address));
                        if (available < stride)
                        {
                            ++result.ExtentTruncatedSegments;
                            break;
                        }
                        const uint8_t *bytes = window.At(address, available);
                        if (!bytes)
                        {
                            ++result.ReadTruncatedSegments;
                            break;
                        }

                        Instruction instruction;
                        if (!decoder_->Decode(bytes, available, address, instruction))
                        {
                            ++result.DecodeTruncatedSegments;
                            result.RecoveredAfterDecodeFailures += startIndex + 1 < starts.size();
                            break;
                        }

                        const uint32_t length = instruction.Length;
                        if (length < stride || length > available || length % stride != 0)
                        {
                            ++result.ExtentTruncatedSegments;
                            break;
                        }
                        ++result.Instructions;
                        if (instruction.bClobbersAll)
                        {
                            ++result.DecodeTruncatedSegments;
                            result.RecoveredAfterDecodeFailures += startIndex + 1 < starts.size();
                            break;
                        }
                        if (instruction.bConditional &&
                            (instruction.Kind == InstructionKind::Branch ||
                             instruction.Kind == InstructionKind::ConditionalBranch ||
                             instruction.Kind == InstructionKind::Return || instruction.Kind == InstructionKind::Call ||
                             instruction.bSwitchesMode || instruction.bBranchesOnTest))
                        {
                            ++result.BasicBlockStops;
                            address += length;
                            break;
                        }
                        const int pc = decoder_->ProgramCounter();
                        if (pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc))
                        {
                            ++result.BasicBlockStops;
                            address += length;
                            break;
                        }
                        lastCallSummarized_ = false;
                        Process(instruction, address);
                        if (result.Instructions >= options_.MaxInstructions)
                            result.BudgetExhausted = true;
                        address += length;
                        if (instruction.Kind == InstructionKind::Branch ||
                            instruction.Kind == InstructionKind::ConditionalBranch ||
                            instruction.Kind == InstructionKind::Return || instruction.Kind == InstructionKind::IfThen ||
                            instruction.bSwitchesMode || instruction.bBranchesOnTest ||
                            (instruction.Kind == InstructionKind::Call && !lastCallSummarized_))
                        {
                            ++result.BasicBlockStops;
                            break;
                        }
                        if (result.BudgetExhausted)
                            break;
                    }
                    if (address > coveredStart)
                        result.DecodedBytes += address - coveredStart;
                    if (address < end)
                        result.UnvisitedEntryBytes += end - address;
                    functionEntryTrusted_ = false;

                    if (result.BudgetExhausted)
                        break;
                }

                result.FetchedBytes = window.BytesFetched();
                result.Recognition = recognition_;
                result.Contracts = std::move(contracts_);
                result.RootHints = std::move(rootHints_);
                return result;
            }

        private:
            uint64_t EntryCodeLimit(const FunctionRange &entry) const
            {
                uint64_t limit = std::min<uint64_t>(entry.End, image_.Module().end);
                const auto next = std::upper_bound(ranges_.Ranges.begin(), ranges_.Ranges.end(), entry.Start,
                                                   [](uint64_t address, const CodeRange &range)
                                                   { return address < range.Start; });
                if (next == ranges_.Ranges.begin())
                    return entry.Start;
                auto range = std::prev(next);
                if (entry.Start >= range->End)
                    return entry.Start;
                uint64_t covered = entry.Start;
                for (; range != ranges_.Ranges.end() && range->Start <= covered && covered < limit; ++range)
                {
                    if (range->End <= covered)
                        continue;
                    if (range->Conflicted || range->Mode == CodeMode::Data ||
                        (range->ModeConfidence >= CodeEvidenceConfidence::Corroborated &&
                         range->Mode != CodeMode::Unknown && range->Mode != entry.Mode))
                        return covered;
                    covered = std::min(limit, range->End);
                }
                return std::min(limit, covered);
            }

            void ResetRoles()
            {
                ClearRoles();
                itState_ = 0;
                const size_t arguments = std::min(decoder_->ArgumentRegisterCount(), roles_.size());
                for (size_t index = 0; index < arguments; ++index)
                {
                    Role role = InputRole();
                    role.Value.Argument = static_cast<int>(index);
                    Assign(static_cast<int>(index), role);
                }
            }

            Role CopyRole(int reg) const
            {
                if (reg < 0 || static_cast<size_t>(reg) >= roles_.size())
                    return {};
                return roles_[static_cast<size_t>(reg)];
            }

            void Assign(int reg, const Role &role)
            {
                if (reg >= 0 && static_cast<size_t>(reg) < roles_.size())
                {
                    // 任何寄存器写入都会使尚未补齐的低半字失效
                    if (reg == pendingLowRegister_)
                        pendingLowRegister_ = -1;
                    Role assigned = role;
                    if (assigned.Kind == RoleKind::Input && assigned.InputId == 0)
                        assigned.InputId = ++nextInputId_;
                    roles_[static_cast<size_t>(reg)] = assigned;
                }
            }

            void ProcessMoveImmediate(const Instruction &instruction, uintptr_t site)
            {
                if (pointerWidth_ == 4 && instruction.OperandWidth == 4 &&
                    instruction.ValueMask == 0xFFFFu && instruction.Dest >= 0)
                {
                    if (!instruction.bComposes)
                    {
                        Assign(instruction.Dest, InputRole());
                        pendingLowRegister_ = instruction.Dest;
                        pendingLowHalf_ = static_cast<uint32_t>(instruction.Value);
                        return;
                    }
                    if (instruction.Dest == pendingLowRegister_)
                    {
                        Role role;
                        role.Kind = RoleKind::Global;
                        role.Global = (static_cast<uintptr_t>(instruction.Value & 0xFFFFu) << 16) |
                                      static_cast<uintptr_t>(pendingLowHalf_);
                        role.GlobalSite = site;
                        role.Value.Address = role.Global;
                        role.ScalarKnown = true;
                        role.Scalar = role.Global;
                        pendingLowRegister_ = -1;
                        Assign(instruction.Dest, role);
                        return;
                    }
                }
                Role role = InputRole();
                if (!instruction.bComposes && instruction.OperandWidth == pointerWidth_)
                {
                    role.ScalarKnown = true;
                    role.Scalar = instruction.Value;
                    role.Value.Address = static_cast<uintptr_t>(instruction.Value);
                }
                Assign(instruction.Dest, role);
            }

            void UpdateArrayEntryAliases(const Role &entry)
            {
                for (auto &role : roles_)
                {
                    if (role.Kind == RoleKind::ArrayEntryPointer && role.EntrySite == entry.EntrySite)
                        role = entry;
                }
            }

            // 槽中保存全局变量地址时返回该地址
            bool ReadSlotPointer(uintptr_t slotAddress, uintptr_t &value) const
            {
                if (pointerWidth_ != 4 && pointerWidth_ != 8)
                    return false;
                const uint64_t limit = pointerWidth_ == 4 ? UINT32_MAX : UINTPTR_MAX;
                if (slotAddress == 0 || slotAddress > limit ||
                    static_cast<uint64_t>(pointerWidth_ - 1) > limit - slotAddress ||
                    !image_.Memory().IsReadable(slotAddress, pointerWidth_) ||
                    !ReadPointerSized(image_.Memory(), slotAddress, pointerWidth_, value))
                    return false;
                return value != 0 && image_.Memory().IsReadable(value, pointerWidth_);
            }

            bool MaterializePointer(const PointerValue &value, uintptr_t &address) const
            {
                if (!value.Known() || value.Argument >= 0 || value.IndexArgument >= 0 || value.PageBase)
                    return false;
                const uint64_t limit = pointerWidth_ == 4 ? UINT32_MAX : UINTPTR_MAX;
                uint64_t resolved = 0;
                if (!AddOffsetU64(value.Address, value.Offset, resolved) || resolved > limit)
                    return false;
                address = static_cast<uintptr_t>(resolved);
                if (value.Dereference)
                {
                    if (!ReadPointerSized(image_.Memory(), address, pointerWidth_, address) || address == 0 ||
                        !AddOffsetU64(address, value.ResultOffset, resolved) || resolved > limit)
                        return false;
                    address = static_cast<uintptr_t>(resolved);
                }
                return address != 0;
            }

            void AddRootHint(const PointerValue &value)
            {
                uintptr_t address = 0;
                if (!MaterializePointer(value, address))
                    return;
                ++recognition_.RootHintAttempts;
                if (address % pointerWidth_ != 0 || !image_.Memory().IsReadable(address, pointerWidth_) ||
                    image_.Memory().IsExecutable(address, 1))
                {
                    ++recognition_.RootHintsRejected;
                    return;
                }
                if (std::find(rootHints_.begin(), rootHints_.end(), address) != rootHints_.end())
                    return;
                if (rootHints_.size() >= options_.MaxRootHints)
                {
                    ++recognition_.RootHintLimitHits;
                    return;
                }
                rootHints_.push_back(address);
            }

            PointerValue SummarizeAccessor(uintptr_t target)
            {
                const auto cached = accessorSummaries_.find(target);
                if (cached != accessorSummaries_.end())
                    return cached->second;
                FunctionRange function;
                if (!functions_.GetEntry(target, function) || !function.CanUseForContract() ||
                    !image_.Module().IsExecutable(target))
                {
                    ++recognition_.UntrustedAccessorEntries;
                    return {};
                }
                const uint64_t end = EntryCodeLimit(function);
                if (end <= target)
                    return {};
                if (accessorSummaries_.size() >= options_.MaxAccessorSummaries)
                {
                    recognition_.AccessorLimitHits = 1;
                    return {};
                }
                // 缓存失败结果，避免同一复杂函数被每个调用点重新解码
                auto [summary, inserted] = accessorSummaries_.emplace(target, PointerValue{});
                (void)inserted;
                const auto decoder = CreateInstructionDecoder(image_.Module().architecture, function.Mode);
                if (!decoder || decoder->RegisterCount() > kMaxTrackedRegisters)
                    return {};
                std::array<PointerValue, kMaxTrackedRegisters> values{};
                for (size_t index = 0; index < std::min(decoder->ArgumentRegisterCount(), values.size()); ++index)
                    values[index].Argument = static_cast<int>(index);
                CodeWindow window(image_.Memory(), 256);
                uintptr_t at = target;
                const size_t limit = std::min<size_t>(options_.MaxAccessorInstructions, 64);
                for (size_t count = 0; count < limit && at < end; ++count)
                {
                    const size_t available = static_cast<size_t>(std::min<uint64_t>(decoder->MaxInstructionBytes(), end - at));
                    const uint8_t *bytes = window.At(at, available);
                    Instruction instruction;
                    if (available < decoder->Stride() || !bytes || !decoder->Decode(bytes, available, at, instruction) ||
                        instruction.Length < decoder->Stride() || instruction.Length > available ||
                        instruction.Length % decoder->Stride() != 0)
                        return {};
                    ++recognition_.AccessorInstructions;
                    if (instruction.bClobbersAll || instruction.Kind == InstructionKind::IfThen ||
                        instruction.bSwitchesMode || instruction.bBranchesOnTest)
                        return {};
                    if (instruction.bConditional)
                    {
                        if (instruction.Kind == InstructionKind::Branch ||
                            instruction.Kind == InstructionKind::ConditionalBranch || instruction.Kind == InstructionKind::Return ||
                            instruction.Kind == InstructionKind::Call)
                            return {};
                        const int pc = decoder->ProgramCounter();
                        if ((pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc)) ||
                            instruction.Dest == decoder->LinkRegister() || instruction.Dest2 == decoder->LinkRegister())
                            return {};
                        if (instruction.Dest >= 0 && static_cast<size_t>(instruction.Dest) < values.size())
                            values[static_cast<size_t>(instruction.Dest)] = {};
                        if (instruction.Dest2 >= 0 && static_cast<size_t>(instruction.Dest2) < values.size())
                            values[static_cast<size_t>(instruction.Dest2)] = {};
                        if (instruction.bWritesBackBase && instruction.Base >= 0 &&
                            static_cast<size_t>(instruction.Base) < values.size())
                            values[static_cast<size_t>(instruction.Base)] = {};
                        at += instruction.Length;
                        continue;
                    }
                    if (instruction.bWritesBackBase)
                        return {};
                    if (instruction.Kind == InstructionKind::Return && function.Mode == CodeMode::Arm64)
                    {
                        uint32_t encoding = 0;
                        std::memcpy(&encoding, bytes, sizeof(encoding));
                        if (encoding != 0xD65F03C0u)
                            return {};
                    }
                    if (instruction.Kind == InstructionKind::Return ||
                        (instruction.Kind == InstructionKind::Branch && instruction.Base == decoder->LinkRegister() &&
                         instruction.Value == 0 && instruction.AccessWidth == 0 && instruction.Dest < 0))
                    {
                        if (!values[0].Known() || values[0].PageBase || values[0].ArgumentShift != 0)
                            return {};
                        summary->second = values[0];
                        ++recognition_.AccessorSummaries;
                        return summary->second;
                    }
                    if (instruction.bConditional || instruction.Kind == InstructionKind::Branch ||
                        instruction.Kind == InstructionKind::ConditionalBranch || instruction.Kind == InstructionKind::IfThen ||
                        instruction.bSwitchesMode || instruction.bBranchesOnTest || instruction.Kind == InstructionKind::Call)
                        return {};
                    const int pc = decoder->ProgramCounter();
                    if ((pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc)) ||
                        instruction.Dest == decoder->LinkRegister() || instruction.Dest2 == decoder->LinkRegister())
                        return {};
                    const auto get = [&values](int reg)
                    { return reg >= 0 && reg < kMaxTrackedRegisters ? values[static_cast<size_t>(reg)] : PointerValue{}; };
                    PointerValue value;
                    switch (instruction.Kind)
                    {
                    case InstructionKind::SetBase:
                        value.Address = static_cast<uintptr_t>(instruction.Value);
                        value.PageBase = !instruction.bExactAddress;
                        break;
                    case InstructionKind::AddImmediate:
                        value = get(instruction.Base);
                        if (instruction.OperandWidth != pointerWidth_)
                            value = {};
                        else if (value.ScalarKnown)
                        {
                            if (instruction.Value > UINT64_MAX - value.Scalar)
                                value = {};
                            else
                            {
                                value.Scalar += instruction.Value;
                                value.Address = static_cast<uintptr_t>(value.Scalar);
                            }
                        }
                        else if (instruction.Value > INT64_MAX ||
                                 !OffsetPointer(value, static_cast<int64_t>(instruction.Value)))
                            value = {};
                        else
                            value.PageBase = false;
                        break;
                    case InstructionKind::LoadLiteral:
                        if (instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends &&
                            instruction.Value <= UINTPTR_MAX)
                        {
                            if (!ReadPointerSized(image_.Memory(), static_cast<uintptr_t>(instruction.Value), pointerWidth_, value.Address))
                                return {};
                        }
                        break;
                    case InstructionKind::Load:
                        if (instruction.MemoryIndex >= 0)
                        {
                            const PointerValue index = get(instruction.MemoryIndex);
                            if (instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends &&
                                index.ScalarKnown && instruction.MemoryIndexShift <= 3 &&
                                index.Scalar <= (static_cast<uint64_t>(INT64_MAX) >> instruction.MemoryIndexShift))
                            {
                                value = get(instruction.Base);
                                const uint64_t scaled = index.Scalar << instruction.MemoryIndexShift;
                                if (scaled > INT64_MAX || !OffsetPointer(value, static_cast<int64_t>(scaled)) ||
                                    value.Dereference)
                                    value = {};
                                else
                                {
                                    value.Dereference = true;
                                    value.PageBase = false;
                                }
                            }
                            else if (instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends &&
                                     index.Argument >= 0 && index.ArgumentShift <= 3 &&
                                     instruction.MemoryIndexShift <= 3 &&
                                     static_cast<unsigned>(index.ArgumentShift) + instruction.MemoryIndexShift <= 3 &&
                                     index.IndexArgument < 0 && !index.Dereference && index.Offset == 0)
                            {
                                value = get(instruction.Base);
                                if (value.Known() && !value.Dereference && value.ArgumentShift == 0)
                                {
                                    value.Dereference = true;
                                    value.IndexArgument = index.Argument;
                                    value.IndexShift = static_cast<uint8_t>(index.ArgumentShift + instruction.MemoryIndexShift);
                                    value.PageBase = false;
                                }
                                else
                                    value = {};
                            }
                        }
                        else if (instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                            value = DereferencePointer(get(instruction.Base), instruction.Offset);
                        break;
                    case InstructionKind::MoveRegister:
                        if (function.Mode == CodeMode::Thumb && instruction.Length == 4 && instruction.ShiftType != ShiftKind::Lsl)
                            return {};
                        if (instruction.OperandWidth == pointerWidth_)
                        {
                            value = get(instruction.Base);
                            if (instruction.Shift != 0)
                            {
                                if (instruction.ShiftType != ShiftKind::Lsl || instruction.Shift > 3 ||
                                    value.IndexArgument >= 0 || value.Dereference || value.Offset != 0)
                                    value = {};
                                else if (value.ScalarKnown)
                                {
                                    if (value.Scalar > (UINT64_MAX >> instruction.Shift))
                                        value = {};
                                    else
                                    {
                                        value.Scalar <<= instruction.Shift;
                                        value.Address = static_cast<uintptr_t>(value.Scalar);
                                    }
                                }
                                else if (value.Argument < 0 || value.ArgumentShift > 3 - instruction.Shift)
                                    value = {};
                                else
                                    value.ArgumentShift = static_cast<uint8_t>(value.ArgumentShift + instruction.Shift);
                            }
                        }
                        break;
                    case InstructionKind::MoveImmediate:
                        if (instruction.OperandWidth == pointerWidth_ && !instruction.bComposes)
                        {
                            value.Address = static_cast<uintptr_t>(instruction.Value);
                            value.Scalar = instruction.Value;
                            value.ScalarKnown = true;
                        }
                        else if (instruction.OperandWidth == pointerWidth_ && instruction.bComposes)
                        {
                            value = get(instruction.Dest);
                            if (!value.Known() || value.Argument >= 0 || value.IndexArgument >= 0 || value.Dereference ||
                                value.Offset != 0 || value.ResultOffset != 0)
                                value = {};
                            else if (pointerWidth_ == 4 && instruction.ValueMask == 0xFFFFu)
                            {
                                value.Address = (value.Address & 0xFFFFu) | (static_cast<uintptr_t>(instruction.Value & 0xFFFFu) << 16);
                                if (value.ScalarKnown)
                                    value.Scalar = (value.Scalar & 0xFFFFu) | ((instruction.Value & 0xFFFFu) << 16);
                            }
                            else
                            {
                                value.Address = (value.Address & ~static_cast<uintptr_t>(instruction.ValueMask)) |
                                                static_cast<uintptr_t>(instruction.Value & instruction.ValueMask);
                                if (value.ScalarKnown)
                                    value.Scalar = (value.Scalar & ~instruction.ValueMask) | (instruction.Value & instruction.ValueMask);
                            }
                        }
                        break;
                    case InstructionKind::Prologue:
                        break;
                    default:
                        return {};
                    }
                    if (instruction.Dest >= 0 && instruction.Dest < kMaxTrackedRegisters)
                        values[static_cast<size_t>(instruction.Dest)] = value;
                    if (instruction.Dest2 >= 0 && instruction.Dest2 < kMaxTrackedRegisters)
                        values[static_cast<size_t>(instruction.Dest2)] = {};
                    at += instruction.Length;
                }
                if (at < end)
                    ++recognition_.AccessorLimitHits;
                return {};
            }

            void ProcessCall(const Instruction &instruction, uintptr_t site)
            {
                std::array<Role, kMaxTrackedRegisters> arguments{};
                const bool direct = instruction.Base < 0 && instruction.Value != 0 && instruction.Value <= UINTPTR_MAX;
                const size_t count = std::min(decoder_->ArgumentRegisterCount(), roles_.size());
                for (size_t index = 0; index < count; ++index)
                {
                    const Role &role = roles_[index];
                    arguments[index] = role;
                }
                ClearCallerSaved();
                if (!direct)
                    return;
                PointerValue value = SummarizeAccessor(static_cast<uintptr_t>(instruction.Value));
                if (!value.Known())
                    return;
                lastCallSummarized_ = true;
                if (value.IndexArgument >= 0)
                {
                    if (!value.Dereference || static_cast<size_t>(value.IndexArgument) >= count)
                    {
                        Assign(0, InputRole());
                        return;
                    }
                    Role baseRole;
                    if (value.Argument >= 0)
                    {
                        if (static_cast<size_t>(value.Argument) >= count)
                        {
                            Assign(0, InputRole());
                            return;
                        }
                        baseRole = arguments[static_cast<size_t>(value.Argument)];
                    }
                    else if (value.Address != 0)
                    {
                        baseRole.Kind = RoleKind::Global;
                        baseRole.Global = value.Address;
                        baseRole.Value.Address = value.Address;
                    }
                    if (value.Offset != 0)
                    {
                        if (baseRole.Kind == RoleKind::Global)
                        {
                            uint64_t adjusted = 0;
                            const uint64_t limit = pointerWidth_ == 4 ? UINT32_MAX : UINTPTR_MAX;
                            if (!AddOffsetU64(baseRole.Global, value.Offset, adjusted) || adjusted > limit)
                            {
                                Assign(0, InputRole());
                                return;
                            }
                            baseRole.Global = static_cast<uintptr_t>(adjusted);
                            baseRole.Value = {};
                            baseRole.Value.Address = baseRole.Global;
                        }
                        else if (baseRole.Kind == RoleKind::Input && !OffsetPointer(baseRole.Value, value.Offset))
                        {
                            Assign(0, InputRole());
                            return;
                        }
                        else if (baseRole.Kind != RoleKind::Global && baseRole.Kind != RoleKind::Input)
                        {
                            Assign(0, InputRole());
                            return;
                        }
                    }
                    const Role &indexRole = arguments[static_cast<size_t>(value.IndexArgument)];
                    Role address = CombineAddressRoles(baseRole, indexRole, value.IndexShift, true, false, site);
                    if (address.Kind == RoleKind::Input && baseRole.Kind == RoleKind::Input &&
                        indexRole.Kind == RoleKind::Input && indexRole.Value.Argument >= 0 &&
                        indexRole.Value.IndexArgument < 0 && !indexRole.Value.Dereference && indexRole.Value.Offset == 0 &&
                        baseRole.Value.ArgumentShift == 0)
                    {
                        address.Value = baseRole.Value;
                        address.Value.IndexArgument = indexRole.Value.Argument;
                        address.Value.IndexShift = static_cast<uint8_t>(indexRole.Value.ArgumentShift + value.IndexShift);
                        if (address.Value.IndexShift > 3)
                            address = InputRole();
                    }
                    else if (address.Kind == RoleKind::Input && baseRole.Kind == RoleKind::Global &&
                             indexRole.Kind == RoleKind::Input && indexRole.Value.Argument >= 0 &&
                             indexRole.Value.IndexArgument < 0 && !indexRole.Value.Dereference &&
                             indexRole.Value.Offset == 0)
                    {
                        address.Value = baseRole.Value;
                        address.Value.IndexArgument = indexRole.Value.Argument;
                        address.Value.IndexShift = static_cast<uint8_t>(indexRole.Value.ArgumentShift + value.IndexShift);
                        if (address.Value.IndexShift > 3)
                            address = InputRole();
                    }
                    if (address.Kind == RoleKind::Input || address.Kind == RoleKind::None)
                    {
                        Assign(0, InputRole());
                        return;
                    }
                    Instruction load;
                    load.Kind = InstructionKind::Load;
                    load.Dest = 0;
                    load.AccessWidth = pointerWidth_;
                    ProcessLoad(load, address, site);
                    if (value.ResultOffset != 0)
                    {
                        Role result = CopyRole(0);
                        const int64_t currentOffset = result.BlocksOffset;
                        if (result.Kind == RoleKind::BlockPointer &&
                            value.ResultOffset >= static_cast<int64_t>(INT32_MIN) - currentOffset &&
                            value.ResultOffset <= static_cast<int64_t>(INT32_MAX) - currentOffset)
                            result.BlocksOffset = static_cast<int32_t>(currentOffset + value.ResultOffset);
                        else if (result.Kind == RoleKind::Input && result.Value.Dereference &&
                                 !OffsetPointer(result.Value, value.ResultOffset))
                            result = InputRole();
                        else if (result.Kind != RoleKind::BlockPointer &&
                                 !(result.Kind == RoleKind::Input && result.Value.Dereference))
                            result = InputRole();
                        Assign(0, result);
                    }
                    return;
                }
                if (value.Argument >= 0)
                {
                    if (static_cast<size_t>(value.Argument) >= count)
                        return;
                    const Role &argument = arguments[static_cast<size_t>(value.Argument)];
                    if (argument.Kind != RoleKind::Global && argument.Kind != RoleKind::Input)
                    {
                        Assign(0, InputRole());
                        return;
                    }
                    PointerValue actual = argument.Value;
                    AddRootHint(actual);
                    if (!OffsetPointer(actual, value.Offset))
                        return;
                    if (value.Dereference)
                    {
                        actual = DereferencePointer(actual, 0);
                        if (!OffsetPointer(actual, value.ResultOffset))
                            return;
                    }
                    value = actual;
                }
                AddRootHint(value);
                Role role = InputRole();
                role.Value = value;
                uintptr_t address = 0;
                if (MaterializePointer(value, address) && image_.Memory().IsReadable(address, pointerWidth_))
                {
                    role.Kind = RoleKind::Global;
                    role.Global = address;
                    role.GlobalSite = site;
                    role.Value = {};
                    role.Value.Address = address;
                }
                // 两种受支持的 AAPCS 都通过 r0/x0 返回指针
                Assign(0, role);
            }

            void ClearRoles()
            {
                for (auto &role : roles_)
                    role = Role{};
                pendingLowRegister_ = -1;
            }

            void ClearCallerSaved()
            {
                if (!decoder_)
                    return;
                const size_t registers = roles_.size();
                for (size_t index = 0; index < registers; ++index)
                {
                    if (decoder_->IsCallerSaved(static_cast<int>(index)))
                        Assign(static_cast<int>(index), Role{});
                }
                Assign(decoder_->LinkRegister(), Role{});
            }

            void Record(const Role &role, uintptr_t site)
            {
                if (!functionEntryTrusted_ || site < functionStart_ || site >= functionLimit_)
                {
                    ++recognition_.UntrustedContractEntries;
                    return;
                }
                ++recognition_.RecordAttempts;
                if (role.HeaderSite == 0)
                    ++recognition_.RecordsWithoutHeader;

                if (role.BlocksOffset < 0)
                {
                    ++recognition_.RejectedBlocksOffset;
                    return;
                }
                if (role.BlocksBit < 8 || role.BlocksBit > 24)
                {
                    ++recognition_.RejectedBlocksBit;
                    return;
                }
                if (role.EntryStride != 2 && role.EntryStride != 4)
                {
                    ++recognition_.RejectedStride;
                    return;
                }
                if (role.HeaderOffset < 0 || role.HeaderOffset > 64)
                {
                    ++recognition_.RejectedHeaderOffset;
                    return;
                }
                if (role.StringOffset < role.HeaderOffset + 2 || role.StringOffset > 64)
                {
                    ++recognition_.RejectedStringOffset;
                    return;
                }
                if (role.LengthShift != 0 && (role.LengthShift < 1 || role.LengthShift > 15))
                {
                    ++recognition_.RejectedLengthShift;
                    return;
                }
                if (role.HeaderSite == 0 || !role.IndexOriginsMatch || role.IdMask == 0 ||
                    role.IdMask != ((uint64_t{1} << role.BlocksBit) - 1))
                {
                    ++recognition_.RejectedIdMask;
                    return;
                }

                NameStoreContract contract;
                contract.Root = role.Global;
                contract.State = ContractState::Observed;
                contract.Family = NameStoreFamily::Pool;
                contract.Evidence.push_back({EvidenceKind::FunctionEntryWitness, functionStart_,
                                             static_cast<uint64_t>(functionConfidence_)});
                contract.Evidence.push_back({EvidenceKind::CodeModeWitness, functionStart_,
                                             static_cast<uint64_t>(functionMode_)});
                contract.Evidence.push_back({EvidenceKind::CodeScanBoundWitness, functionStart_, functionLimit_});
                contract.NamePool.BlocksOffset = role.BlocksOffset;
                contract.NamePool.BlocksBit = role.BlocksBit;
                contract.NamePool.EntryStride = role.EntryStride;
                contract.NamePool.HeaderOffset = role.HeaderOffset;
                contract.NamePool.StringOffset = role.StringOffset;
                contract.NamePool.LengthShift = role.LengthShift;
                contract.NamePool.WideMask = role.WideMask;

                if (role.Global != 0)
                    contract.Evidence.push_back({EvidenceKind::GlobalBase, role.GlobalSite, role.Global});
                else
                    contract.Evidence.push_back({EvidenceKind::UnresolvedRoot, functionStart_, 0});
                contract.Evidence.push_back({EvidenceKind::Shift, role.ShiftSite, static_cast<uint64_t>(role.BlocksBit)});
                contract.Evidence.push_back({EvidenceKind::ScaleAdd, role.BlockSlotSite, pointerWidth_});
                contract.Evidence.push_back({EvidenceKind::TableLoad, role.TableLoadSite, static_cast<uint64_t>(role.BlocksOffset)});
                contract.Evidence.push_back({EvidenceKind::Mask, role.EntryIndexSite, role.IdMask});
                contract.Evidence.push_back({EvidenceKind::EntryLoad, role.EntrySite, static_cast<uint64_t>(role.EntryStride)});
                contract.Evidence.push_back({EvidenceKind::HeaderLoad, role.HeaderSite, static_cast<uint64_t>(role.HeaderOffset)});
                if (role.LengthShift > 0)
                    contract.Evidence.push_back({EvidenceKind::Shift, role.LengthSite, static_cast<uint64_t>(role.LengthShift)});
                if (role.WideMask != 0)
                    contract.Evidence.push_back({EvidenceKind::WidthTest, role.TestSite, role.WideMask});
                if (role.TextSite != 0)
                    contract.Evidence.push_back({EvidenceKind::TextOffset, role.TextSite, static_cast<uint64_t>(role.StringOffset)});

                const bool complete = contract.NamePool.Complete();
                if (!complete)
                    ++recognition_.IncompleteRecords;
                for (auto &existing : contracts_)
                {
                    if (SameChain(existing, contract))
                    {
                        if (complete && !existing.Complete())
                            existing = std::move(contract);
                        return;
                    }
                }

                if (contracts_.size() < options_.MaxContracts)
                {
                    contracts_.push_back(std::move(contract));
                    return;
                }
                ++recognition_.ContractLimitHits;
                if (!complete)
                    return;
                for (auto &existing : contracts_)
                {
                    if (!existing.Complete())
                    {
                        existing = std::move(contract);
                        return;
                    }
                }
            }

            void RecordArray(const Role &role, uintptr_t site)
            {
                if (!functionEntryTrusted_ || site < functionStart_ || site >= functionLimit_)
                {
                    ++recognition_.UntrustedContractEntries;
                    return;
                }
                ++recognition_.ArrayRecordAttempts;
                if (role.EntryIndexOffset < 0)
                {
                    ++recognition_.ArrayRecordsWithoutIndex;
                    return;
                }
                if (role.StringOffset < 0)
                {
                    ++recognition_.ArrayRecordsWithoutText;
                    return;
                }
                if (role.BlocksOffset < 0)
                {
                    ++recognition_.RejectedArrayChunksOffset;
                    return;
                }
                if (role.BlocksBit < 8 || role.BlocksBit > 24)
                {
                    ++recognition_.RejectedArrayChunkShift;
                    return;
                }
                if (role.EntryStride < 4 || role.EntryStride > 64 || role.EntryStride % 4 != 0)
                {
                    ++recognition_.RejectedArrayEntryStride;
                    return;
                }
                if (role.EntryIndexOffset > 64)
                {
                    ++recognition_.RejectedArrayIndexOffset;
                    return;
                }
                if (role.StringOffset < role.EntryIndexOffset + 4 || role.StringOffset > 128)
                {
                    ++recognition_.RejectedArrayStringOffset;
                    return;
                }

                NameStoreContract contract;
                contract.Root = role.Global;
                contract.State = ContractState::Observed;
                contract.Family = NameStoreFamily::Array;
                contract.Evidence.push_back({EvidenceKind::FunctionEntryWitness, functionStart_,
                                             static_cast<uint64_t>(functionConfidence_)});
                contract.Evidence.push_back({EvidenceKind::CodeModeWitness, functionStart_,
                                             static_cast<uint64_t>(functionMode_)});
                contract.Evidence.push_back({EvidenceKind::CodeScanBoundWitness, functionStart_, functionLimit_});
                contract.NameArray = {role.BlocksOffset, role.BlocksBit, role.EntryStride,
                                      static_cast<int32_t>(role.EntryIndexOffset), role.StringOffset};

                if (role.Global != 0)
                    contract.Evidence.push_back({EvidenceKind::GlobalBase, role.GlobalSite, role.Global});
                else
                    contract.Evidence.push_back({EvidenceKind::UnresolvedRoot, functionStart_, 0});
                contract.Evidence.push_back({EvidenceKind::Shift, role.ShiftSite, static_cast<uint64_t>(role.BlocksBit)});
                contract.Evidence.push_back({EvidenceKind::ScaleAdd, role.BlockSlotSite, pointerWidth_});
                contract.Evidence.push_back({EvidenceKind::TableLoad, role.TableLoadSite, static_cast<uint64_t>(role.BlocksOffset)});
                contract.Evidence.push_back({EvidenceKind::EntryLoad, role.EntrySite, static_cast<uint64_t>(role.EntryStride)});
                contract.Evidence.push_back({EvidenceKind::EntryLoad, role.EntryIndexSite, static_cast<uint64_t>(role.EntryIndexOffset)});
                contract.Evidence.push_back({EvidenceKind::TextOffset, role.TextSite, static_cast<uint64_t>(role.StringOffset)});

                for (const auto &existing : contracts_)
                {
                    if (SameChain(existing, contract))
                        return;
                }
                if (contracts_.size() < options_.MaxContracts)
                {
                    contracts_.push_back(std::move(contract));
                    return;
                }
                if (contract.Complete())
                {
                    for (auto &existing : contracts_)
                    {
                        if (!existing.Complete())
                        {
                            existing = std::move(contract);
                            return;
                        }
                    }
                }
                ++recognition_.ContractLimitHits;
            }

            void InvalidatePathValues()
            {
                ClearRoles();
            }

            void InvalidateWrites(const Instruction &instruction)
            {
                switch (instruction.Kind)
                {
                case InstructionKind::Call:
                    ClearCallerSaved();
                    return;
                case InstructionKind::Branch:
                case InstructionKind::Return:
                    ClearRoles();
                    return;
                case InstructionKind::Store:
                case InstructionKind::StorePair:
                case InstructionKind::ConditionalBranch:
                case InstructionKind::TestBit:
                case InstructionKind::Prologue:
                case InstructionKind::IfThen:
                    break;
                default:
                {
                    const int pc = decoder_->ProgramCounter();
                    if (pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc))
                    {
                        ClearRoles();
                        return;
                    }
                    Assign(instruction.Dest, Role{});
                    Assign(instruction.Dest2, Role{});
                    break;
                }
                }
                if (instruction.bWritesBackBase)
                    Assign(instruction.Base, Role{});
            }

            Role CombineAddressRoles(const Role &baseValue, const Role &indexValue, uint8_t shift,
                                     bool scalesIndex, bool allowSwap, uintptr_t site)
            {
                Role base = baseValue;
                Role source = indexValue;
                if (allowSwap && shift == 0 && source.Kind == RoleKind::BlockPointer &&
                    (base.Kind == RoleKind::ArrayWithin || base.Kind == RoleKind::EntryIndex))
                    std::swap(base, source);

                const unsigned blockIndexShift = source.Kind == RoleKind::BlockIndex
                                                     ? static_cast<unsigned>(source.AddressShift) + shift
                                                     : shift;
                if (scalesIndex && blockIndexShift == pointerShift_ &&
                    (base.Kind == RoleKind::Global || base.Kind == RoleKind::Input) &&
                    source.Kind == RoleKind::BlockIndex)
                {
                    ++recognition_.BlockSlots;
                    ++recognition_.ArrayChunkSlots;
                    Role role;
                    role.Kind = RoleKind::BlockSlot;
                    role.Global = base.Kind == RoleKind::Global ? base.Global : 0;
                    role.GlobalSite = base.GlobalSite;
                    role.Value = base.Value;
                    role.InputId = source.InputId;
                    role.InputWidth = source.InputWidth;
                    role.IndexViewWidth = source.IndexViewWidth;
                    role.BlocksBit = source.BlocksBit;
                    role.Shift = source.Shift;
                    role.AddressShift = static_cast<uint8_t>(blockIndexShift);
                    role.ShiftSite = source.ShiftSite;
                    role.BlockSlotSite = site;
                    return role;
                }

                if (base.Kind == RoleKind::BlockPointer && source.Kind == RoleKind::ArrayWithin &&
                    !SameIndexOrigin(base, source))
                {
                    ++recognition_.RejectedIndexOrigins;
                    return InputRole();
                }
                if (scalesIndex && source.Kind == RoleKind::Input && source.ScalarKnown && shift <= 3 &&
                    source.Scalar <= ((pointerWidth_ == 4 ? static_cast<uint64_t>(UINT32_MAX)
                                                          : static_cast<uint64_t>(UINTPTR_MAX)) >>
                                      shift))
                {
                    const uintptr_t byteOffset = static_cast<uintptr_t>(source.Scalar << shift);
                    if (base.Kind == RoleKind::Global)
                    {
                        const uintptr_t limit = pointerWidth_ == 4 ? static_cast<uintptr_t>(UINT32_MAX) : UINTPTR_MAX;
                        if (base.Global > limit || byteOffset > limit - base.Global)
                            return InputRole();
                        Role role = base;
                        role.Global += byteOffset;
                        role.Value = {};
                        role.Value.Address = role.Global;
                        if (shift == pointerShift_)
                        {
                            role.Kind = RoleKind::BlockSlot;
                            role.BlockSlotSite = site;
                            return role;
                        }
                        return role;
                    }
                    if (base.Kind == RoleKind::Input && base.Value.Known())
                    {
                        Role role = base;
                        if (!OffsetPointer(role.Value, static_cast<int64_t>(byteOffset)))
                            return InputRole();
                        return role;
                    }
                    if (base.Kind == RoleKind::BlockPointer && shift >= 1)
                    {
                        Role role = base;
                        role.Kind = RoleKind::Entry;
                        role.EntryStride = static_cast<int32_t>(uint32_t{1} << shift);
                        role.IndexOriginsMatch = false;
                        role.EntrySite = site;
                        return role;
                    }
                }
                const unsigned indexShift = source.Kind == RoleKind::BlockIndex
                                                ? blockIndexShift
                                                : static_cast<unsigned>(source.Shift) + shift;
                if (scalesIndex && indexShift >= 1 && indexShift <= 3 &&
                    base.Kind == RoleKind::BlockPointer && source.Kind == RoleKind::EntryIndex)
                {
                    if (base.BlocksBit > 0 && source.BlocksBit > 0 && base.BlocksBit != source.BlocksBit)
                    {
                        ++recognition_.EntrySplitMismatches;
                        return InputRole();
                    }
                    ++recognition_.EntryAddresses;
                    Role role = base;
                    role.Kind = RoleKind::Entry;
                    role.IndexOriginsMatch = SameIndexOrigin(base, source) &&
                                             source.IdMask != 0 && std::has_single_bit(source.IdMask + 1);
                    role.BlocksBit = source.BlocksBit;
                    role.EntryStride = static_cast<int32_t>(uint32_t{1} << indexShift);
                    role.IdMask = source.IdMask;
                    role.Shift = static_cast<uint8_t>(indexShift);
                    role.Width = source.Width;
                    role.EntryIndexSite = source.EntryIndexSite;
                    role.EntrySite = site;
                    return role;
                }

                if (scalesIndex && indexShift >= 2 && indexShift <= 3 &&
                    base.Kind == RoleKind::BlockPointer && source.Kind == RoleKind::ArrayWithin)
                {
                    if (base.BlocksBit > 0 && source.BlocksBit > 0 && base.BlocksBit != source.BlocksBit)
                    {
                        ++recognition_.EntrySplitMismatches;
                        return InputRole();
                    }
                    ++recognition_.ArrayEntrySlots;
                    Role role = base;
                    role.Kind = RoleKind::ArrayEntrySlot;
                    role.Shift = static_cast<uint8_t>(indexShift);
                    role.EntryStride = static_cast<int32_t>(uint32_t{1} << role.Shift);
                    return role;
                }
                return InputRole();
            }

            void ProcessLoad(const Instruction &instruction, const Role &base, uintptr_t site)
            {
                if (base.Kind == RoleKind::BlockSlot && instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                {
                    Role role = base;
                    role.Kind = RoleKind::BlockPointer;
                    role.BlocksOffset = static_cast<int32_t>(instruction.Offset);
                    role.TableLoadSite = site;
                    Assign(instruction.Dest, role);
                    return;
                }
                if (base.Kind == RoleKind::Entry && instruction.AccessWidth == 2 && !instruction.bSignExtends)
                {
                    ++recognition_.HeaderLoads;
                    Role role = base;
                    role.Kind = RoleKind::Header;
                    role.HeaderOffset = static_cast<int32_t>(instruction.Offset);
                    role.StringOffset = role.HeaderOffset + 2;
                    role.HeaderSite = site;
                    Assign(instruction.Dest, role);
                    Record(role, site);
                    return;
                }
                if ((base.Kind == RoleKind::ArrayEntrySlot ||
                     (base.Kind == RoleKind::Entry && base.IndexOriginsMatch && base.EntryStride >= pointerWidth_)) &&
                    instruction.AccessWidth == pointerWidth_ && instruction.Offset == 0 && !instruction.bSignExtends)
                {
                    if (base.Kind == RoleKind::Entry)
                        ++recognition_.ArrayEntrySlots;
                    ++recognition_.ArrayEntryLoads;
                    Role role = base;
                    role.Kind = RoleKind::ArrayEntryPointer;
                    role.StringOffset = -1;
                    role.EntrySite = site;
                    Assign(instruction.Dest, role);
                    return;
                }
                if (base.Kind == RoleKind::Global && instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                {
                    uint64_t slotAddress = 0;
                    uintptr_t value = 0;
                    const uint64_t limit = pointerWidth_ == 4 ? UINT32_MAX : UINTPTR_MAX;
                    if (base.Global != 0 && AddOffsetU64(base.Global, instruction.Offset, slotAddress) &&
                        slotAddress <= limit && ReadSlotPointer(static_cast<uintptr_t>(slotAddress), value))
                    {
                        Role role;
                        role.Kind = RoleKind::Global;
                        role.Global = value;
                        if (base.Value.Known())
                            role.Value.Address = value;
                        role.GlobalSite = site;
                        role.TableLoadSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    Role role = InputRole();
                    role.Value = DereferencePointer(base.Value, instruction.Offset);
                    Assign(instruction.Dest, role);
                    return;
                }
                if (base.Kind == RoleKind::ArrayEntryPointer && instruction.AccessWidth == 4 && !instruction.bSignExtends)
                {
                    ++recognition_.ArrayIndexLoads;
                    Role role = base;
                    role.EntryIndexOffset = instruction.Offset;
                    role.EntryIndexSite = site;
                    UpdateArrayEntryAliases(role);
                    role.Kind = RoleKind::ArrayIndexField;
                    Assign(instruction.Dest, role);
                    RecordArray(role, site);
                    return;
                }
                Role role = InputRole();
                if (base.Kind == RoleKind::Input && instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                {
                    if (base.Value.IndexArgument >= 0 && !base.Value.Dereference)
                    {
                        role.Value = base.Value;
                        role.Value.Dereference = true;
                        role.Value.PageBase = false;
                    }
                    else
                        role.Value = DereferencePointer(base.Value, instruction.Offset);
                }
                Assign(instruction.Dest, role);
            }

            void Process(const Instruction &instruction, uintptr_t site)
            {
                if (instruction.Kind == InstructionKind::IfThen)
                {
                    if (itState_ != 0)
                    {
                        ClearRoles();
                        return;
                    }
                    itState_ = static_cast<uint8_t>(instruction.Value);
                    return;
                }
                bool conditional = instruction.bConditional;
                if (itState_ != 0)
                {
                    conditional = conditional || (itState_ >> 4) != 0xEu;
                    // ITAdvance：末三位为零时结束，否则只左移状态的低五位
                    itState_ = (itState_ & 0x7u) == 0
                                   ? 0
                                   : static_cast<uint8_t>((itState_ & 0xE0u) | ((itState_ << 1) & 0x1Fu));
                }
                if (instruction.bClobbersAll)
                {
                    ClearRoles();
                    return;
                }
                const bool load = instruction.Kind == InstructionKind::Load || instruction.Kind == InstructionKind::LoadPair;
                const bool overlappingWriteback = instruction.bWritesBackBase && load && instruction.Base >= 0 &&
                                                  (instruction.Base == instruction.Dest || instruction.Base == instruction.Dest2);
                if (conditional || overlappingWriteback)
                {
                    // 条件写入不能产生确定值；写回与加载目标重叠时也不消费本次加载证据
                    InvalidateWrites(instruction);
                    if (instruction.Kind == InstructionKind::ConditionalBranch)
                        InvalidatePathValues();
                    return;
                }
                ProcessDataFlow(instruction, site);
                if (instruction.Kind == InstructionKind::ConditionalBranch ||
                    (instruction.Kind == InstructionKind::TestBit && instruction.bBranchesOnTest))
                    InvalidatePathValues();
                // 本次访问使用旧基址与有效偏移；写回后不能继续沿用旧基址角色
                if (instruction.bWritesBackBase)
                    Assign(instruction.Base, Role{});
            }

            void ProcessDataFlow(const Instruction &instruction, uintptr_t site)
            {
                switch (instruction.Kind)
                {
                case InstructionKind::SetBase:
                {
                    ++recognition_.BaseInstructions;
                    Role role;
                    role.Kind = RoleKind::Global;
                    role.Global = static_cast<uintptr_t>(instruction.Value);
                    role.PageBase = !instruction.bExactAddress;
                    role.GlobalSite = site;
                    role.Value.Address = role.Global;
                    role.Value.PageBase = role.PageBase;
                    Assign(instruction.Dest, role);
                    return;
                }
                case InstructionKind::AddImmediate:
                {
                    const Role base = CopyRole(instruction.Base);
                    if (instruction.OperandWidth != pointerWidth_)
                    {
                        Assign(instruction.Dest, InputRole());
                        return;
                    }
                    if (base.Kind == RoleKind::Global)
                    {
                        Role role = base;
                        if (role.PageBase)
                        {
                            role.PageBase = false;
                        }
                        const uint64_t limit = pointerWidth_ == 4 ? UINT32_MAX : UINTPTR_MAX;
                        if (instruction.Value > limit || role.Global > limit - instruction.Value)
                        {
                            Assign(instruction.Dest, InputRole());
                            return;
                        }
                        role.Global += static_cast<uintptr_t>(instruction.Value);
                        role.Value = {};
                        if (base.Value.Known())
                            role.Value.Address = role.Global;
                        if (base.ScalarKnown && instruction.Value <= UINT64_MAX - base.Scalar)
                        {
                            role.ScalarKnown = true;
                            role.Scalar = base.Scalar + instruction.Value;
                        }
                        Assign(instruction.Dest, role);
                        return;
                    }
                    if (base.Kind == RoleKind::Input && base.ScalarKnown && instruction.Value <= UINT64_MAX - base.Scalar)
                    {
                        Role role = base;
                        role.Scalar += instruction.Value;
                        role.Value.Address = static_cast<uintptr_t>(role.Scalar);
                        Assign(instruction.Dest, role);
                        return;
                    }
                    if (base.Kind == RoleKind::Input && base.Value.Known() && instruction.Value <= INT64_MAX)
                    {
                        Role role = base;
                        role.InputId = 0;
                        if (!OffsetPointer(role.Value, static_cast<int64_t>(instruction.Value)))
                            role.Value = {};
                        else
                            role.Value.PageBase = false;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    if (base.Kind == RoleKind::Entry)
                    {
                        Role role = base;
                        role.Kind = RoleKind::Text;
                        role.StringOffset = static_cast<int32_t>(std::min<uint64_t>(instruction.Value, 0x7FFFFFFF));
                        role.TextSite = site;
                        Assign(instruction.Dest, role);
                        Record(role, site);
                        return;
                    }
                    if (base.Kind == RoleKind::ArrayEntryPointer)
                    {
                        ++recognition_.ArrayTextBases;
                        Role role = base;
                        role.StringOffset = static_cast<int32_t>(std::min<uint64_t>(instruction.Value, 0x7FFFFFFF));
                        role.TextSite = site;
                        UpdateArrayEntryAliases(role);
                        role.Kind = RoleKind::ArrayText;
                        Assign(instruction.Dest, role);
                        RecordArray(role, site);
                        return;
                    }
                    Assign(instruction.Dest, InputRole());
                    return;
                }
                case InstructionKind::AddShiftedRegister:
                case InstructionKind::AddExtendedRegister:
                {
                    const bool scalesIndex = instruction.Kind == InstructionKind::AddShiftedRegister
                                                 ? instruction.ShiftType == ShiftKind::Lsl
                                                 : (instruction.Extend == ExtendKind::Uxtw || instruction.Extend == ExtendKind::Uxtx ||
                                                    instruction.Extend == ExtendKind::Sxtw || instruction.Extend == ExtendKind::Sxtx);
                    const Role role = CombineAddressRoles(CopyRole(instruction.Base), CopyRole(instruction.Source),
                                                          instruction.Shift, scalesIndex,
                                                          instruction.Kind == InstructionKind::AddShiftedRegister &&
                                                              instruction.ShiftType == ShiftKind::Lsl && instruction.Shift == 0,
                                                          site);
                    Assign(instruction.Dest, role);
                    return;
                }
                case InstructionKind::Load:
                {
                    Role base = CopyRole(instruction.Base);
                    if (instruction.MemoryIndex >= 0)
                    {
                        const Role index = CopyRole(instruction.MemoryIndex);
                        const Role address = CombineAddressRoles(base, index, instruction.MemoryIndexShift,
                                                                 true, false, site);
                        base = address;
                        if (base.Kind == RoleKind::Input || base.Kind == RoleKind::None)
                        {
                            Role deferred;
                            const Role originalBase = CopyRole(instruction.Base);
                            if (address.Kind == RoleKind::Input &&
                                (originalBase.Kind == RoleKind::Input || originalBase.Kind == RoleKind::Global) &&
                                index.Kind == RoleKind::Input && index.Value.Argument >= 0 &&
                                !index.Value.Dereference && index.Value.Offset == 0 &&
                                (originalBase.Kind == RoleKind::Global ||
                                 (originalBase.Value.Known() && originalBase.Value.ArgumentShift == 0)))
                            {
                                deferred = InputRole();
                                deferred.Value = originalBase.Value;
                                if (originalBase.Kind == RoleKind::Global)
                                    deferred.Value.Address = originalBase.Global;
                                deferred.Value.IndexArgument = index.Value.Argument;
                                deferred.Value.IndexShift = static_cast<uint8_t>(index.Value.ArgumentShift +
                                                                                 instruction.MemoryIndexShift);
                                if (index.Value.ScalarKnown || deferred.Value.IndexShift > 3)
                                    deferred = InputRole();
                            }
                            else
                                deferred = InputRole();
                            Assign(instruction.Dest, deferred);
                            return;
                        }
                    }
                    ProcessLoad(instruction, base, site);
                    return;
                }
                case InstructionKind::LoadLiteral:
                {
                    // 字面量槽的内容是全局变量或常量的地址，读出可读地址即可作为基址
                    // 常量槽读出的位型不是可读地址，按未知输入处理
                    uintptr_t value = 0;
                    if (instruction.Value != 0 && instruction.Value <= UINTPTR_MAX &&
                        instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends &&
                        ReadSlotPointer(static_cast<uintptr_t>(instruction.Value), value))
                    {
                        ++recognition_.LiteralSlots;
                        Role role;
                        role.Kind = RoleKind::Global;
                        role.Global = value;
                        role.Value.Address = value;
                        role.GlobalSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    Assign(instruction.Dest, InputRole());
                    return;
                }
                case InstructionKind::MoveImmediate:
                    ProcessMoveImmediate(instruction, site);
                    return;
                case InstructionKind::MoveRegister:
                {
                    Role role = CopyRole(instruction.Base);
                    if (decoder_->Stride() == 2 && instruction.Length == 4 && instruction.ShiftType != ShiftKind::Lsl)
                    {
                        Assign(instruction.Dest, InputRole());
                        return;
                    }
                    if (instruction.Shift != 0)
                    {
                        if (role.Kind == RoleKind::Input && role.ScalarKnown && instruction.ShiftType == ShiftKind::Lsl &&
                            instruction.Shift <= 3)
                        {
                            if (role.Scalar > (UINT64_MAX >> instruction.Shift))
                                role = InputRole();
                            else
                            {
                                role.Scalar <<= instruction.Shift;
                                role.Value.Address = static_cast<uintptr_t>(role.Scalar);
                            }
                            Assign(instruction.Dest, role);
                            return;
                        }
                        if (role.Kind == RoleKind::Input && instruction.ShiftType == ShiftKind::Lsl && instruction.Shift <= 3)
                        {
                            role.Kind = RoleKind::EntryIndex;
                            role.Value = {};
                            role.Shift = 0;
                            role.EntryIndexSite = site;
                        }
                        if (role.Kind == RoleKind::BlockIndex && instruction.ShiftType == ShiftKind::Lsl &&
                            instruction.Shift <= 3)
                        {
                            const unsigned shift = static_cast<unsigned>(role.AddressShift) + instruction.Shift;
                            if (shift <= 3 && static_cast<unsigned>(role.BlocksBit) + shift <= instruction.OperandWidth * 8u)
                            {
                                role.AddressShift = static_cast<uint8_t>(shift);
                                Assign(instruction.Dest, role);
                                return;
                            }
                            Assign(instruction.Dest, InputRole());
                            return;
                        }
                        const unsigned shift = static_cast<unsigned>(role.Shift) + instruction.Shift;
                        if (instruction.ShiftType != ShiftKind::Lsl ||
                            (role.Kind != RoleKind::ArrayWithin && role.Kind != RoleKind::EntryIndex) ||
                            shift > 3 || (role.BlocksBit > 0 && static_cast<unsigned>(role.BlocksBit) + shift > instruction.OperandWidth * 8u))
                        {
                            Assign(instruction.Dest, InputRole());
                            return;
                        }
                        SetIndexWidth(role, role, instruction.OperandWidth);
                        role.Shift = static_cast<uint8_t>(shift);
                        if (role.Kind == RoleKind::EntryIndex)
                            role.EntryStride = static_cast<int32_t>(uint32_t{1} << shift);
                    }
                    else if (role.Kind == RoleKind::Input)
                    {
                        // W 寄存器复制保留同一索引来源，但不能继续把截断结果当作指针
                        if (instruction.OperandWidth != pointerWidth_)
                            role.Value = {};
                        role.InputWidth = role.InputWidth == 0 ? instruction.OperandWidth
                                                               : std::min(role.InputWidth, instruction.OperandWidth);
                    }
                    else if (instruction.OperandWidth != pointerWidth_ && role.Kind == RoleKind::Global)
                    {
                        role = InputRole();
                        role.InputWidth = instruction.OperandWidth;
                    }
                    else if (instruction.OperandWidth < role.InputWidth)
                    {
                        // 先提取高位再截断不能等价于从窄输入提取块索引
                        role.InputId = 0;
                    }
                    Assign(instruction.Dest, role);
                    return;
                }
                case InstructionKind::SignExtend:
                {
                    Role role = CopyRole(instruction.Base);
                    if (instruction.BitWidth != pointerWidth_ * 8u &&
                        (role.Kind == RoleKind::Global || role.Kind == RoleKind::Input))
                        role = InputRole();
                    if ((role.Kind == RoleKind::ArrayWithin || role.Kind == RoleKind::EntryIndex) &&
                        (role.BlocksBit <= 0 || static_cast<unsigned>(role.BlocksBit) + role.Shift >= instruction.BitWidth))
                        role.InputId = 0;
                    Assign(instruction.Dest, role);
                    return;
                }
                case InstructionKind::LogicalShiftRight:
                case InstructionKind::ArithmeticShiftRight:
                {
                    const Role base = CopyRole(instruction.Base);
                    if (base.Kind == RoleKind::Header)
                    {
                        Role header = base;
                        header.LengthShift = instruction.Shift;
                        header.LengthSite = site;
                        Assign(instruction.Base, header);
                        Role length = header;
                        length.Kind = RoleKind::Length;
                        Assign(instruction.Dest, length);
                        Record(header, site);
                        return;
                    }
                    if (base.Kind == RoleKind::Input && instruction.Shift >= 8 && instruction.Shift <= 24)
                    {
                        ++recognition_.ArrayChunkShifts;
                        Role role;
                        role.Kind = RoleKind::BlockIndex;
                        role.InputId = base.InputId;
                        SetIndexWidth(role, base, instruction.OperandWidth);
                        role.BlocksBit = instruction.Shift;
                        role.Shift = instruction.Shift;
                        role.ShiftSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    Assign(instruction.Dest, InputRole());
                    return;
                }
                case InstructionKind::BitfieldExtract:
                {
                    const Role base = CopyRole(instruction.Base);
                    if (base.Kind == RoleKind::Input && instruction.Shift == 0 &&
                        instruction.BitWidth >= 8 && instruction.BitWidth <= 24)
                    {
                        Role role;
                        role.Kind = RoleKind::EntryIndex;
                        role.InputId = base.InputId;
                        SetIndexWidth(role, base, instruction.OperandWidth);
                        role.BlocksBit = instruction.BitWidth;
                        role.IdMask = SingleBitMask(instruction.BitWidth);
                        role.Shift = 0;
                        role.EntryIndexSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    if (base.Kind == RoleKind::Input && instruction.Shift >= 8 && instruction.Shift <= 24)
                    {
                        ++recognition_.ArrayChunkShifts;
                        Role role;
                        role.Kind = RoleKind::BlockIndex;
                        role.InputId = base.InputId;
                        SetIndexWidth(role, base, instruction.OperandWidth);
                        role.BlocksBit = instruction.Shift;
                        role.Shift = instruction.Shift;
                        role.Width = instruction.BitWidth;
                        role.ShiftSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    Assign(instruction.Dest, InputRole());
                    return;
                }
                case InstructionKind::BitfieldInsert:
                {
                    const Role base = CopyRole(instruction.Base);
                    if (base.Kind == RoleKind::Input && instruction.Shift <= 2)
                    {
                        Role role;
                        role.Kind = RoleKind::EntryIndex;
                        role.InputId = base.InputId;
                        SetIndexWidth(role, base, instruction.OperandWidth);
                        role.Shift = instruction.Shift;
                        role.Width = instruction.BitWidth;
                        role.IdMask = SingleBitMask(instruction.BitWidth);
                        role.BlocksBit = static_cast<int32_t>(std::bit_width(role.IdMask));
                        role.EntryStride = static_cast<int32_t>(uint32_t{1} << instruction.Shift);
                        role.EntryIndexSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    Assign(instruction.Dest, InputRole());
                    return;
                }
                case InstructionKind::AndImmediate:
                {
                    const Role base = CopyRole(instruction.Base);
                    if (base.Kind == RoleKind::EntryIndex && base.Shift <= 3 &&
                        instruction.Mask != 0 && (instruction.Mask & ((uint64_t{1} << base.Shift) - 1)) == 0)
                    {
                        Role role = base;
                        SetIndexWidth(role, base, instruction.OperandWidth);
                        role.IdMask = instruction.Mask >> base.Shift;
                        role.BlocksBit = static_cast<int32_t>(std::bit_width(role.IdMask));
                        role.EntryIndexSite = site;
                        Assign(instruction.Dest, role);
                        return;
                    }
                    if (base.Kind == RoleKind::Input && std::has_single_bit(instruction.Mask + 1))
                    {
                        const auto bits = std::bit_width(instruction.Mask);
                        if (bits >= 8 && bits <= 24)
                        {
                            Role role;
                            role.Kind = RoleKind::EntryIndex;
                            role.InputId = base.InputId;
                            SetIndexWidth(role, base, instruction.OperandWidth);
                            role.BlocksBit = static_cast<int32_t>(bits);
                            role.IdMask = instruction.Mask;
                            role.EntryIndexSite = site;
                            role.Shift = 0;
                            Assign(instruction.Dest, role);
                            return;
                        }
                    }
                    Assign(instruction.Dest, InputRole());
                    return;
                }
                case InstructionKind::TestBit:
                {
                    const Role base = CopyRole(instruction.Base);
                    if (base.Kind == RoleKind::Header && instruction.Bit == 0)
                    {
                        Role role = base;
                        role.WideMask = static_cast<uint16_t>(uint16_t{1} << instruction.Bit);
                        role.TestSite = site;
                        Assign(instruction.Base, role);
                        Record(role, site);
                    }
                    return;
                }
                case InstructionKind::LoadPair:
                    Assign(instruction.Dest, InputRole());
                    Assign(instruction.Dest2, InputRole());
                    return;
                case InstructionKind::StorePair:
                case InstructionKind::Store:
                case InstructionKind::ConditionalBranch:
                case InstructionKind::Prologue:
                case InstructionKind::IfThen:
                    return;
                case InstructionKind::Call:
                    ProcessCall(instruction, site);
                    return;
                case InstructionKind::Branch:
                case InstructionKind::Return:
                    ClearRoles();
                    return;
                case InstructionKind::Other:
                    if (instruction.Dest >= 0)
                        Assign(instruction.Dest, InputRole());
                    return;
                }
            }

            const ImageModel &image_;
            const FunctionIndex &functions_;
            const CodeRangeSet &ranges_;
            const InstructionDecoder *decoder_ = nullptr;
            // 由模块指针宽度按范围设置，默认值只是 ARM64 的常见形态
            uint8_t pointerWidth_ = 8;
            uint8_t pointerShift_ = 3;
            uint8_t itState_ = 0;
            // MOVW 记录的待补齐低半字，MOVT 到达时合并为地址
            int pendingLowRegister_ = -1;
            uint32_t pendingLowHalf_ = 0;
            NameContractScanOptions options_;
            std::vector<Role> roles_;
            std::vector<NameStoreContract> contracts_;
            std::vector<uintptr_t> rootHints_;
            std::unordered_map<uintptr_t, PointerValue> accessorSummaries_;
            uint64_t nextInputId_ = 0;
            NameContractRecognitionStats recognition_;
            uintptr_t functionStart_ = 0;
            uint64_t functionLimit_ = 0;
            bool functionEntryTrusted_ = false;
            bool lastCallSummarized_ = false;
            CodeMode functionMode_ = CodeMode::Unknown;
            CodeEvidenceConfidence functionConfidence_ = CodeEvidenceConfidence::Unknown;
        };
    } // namespace

    NameContractScanResult ScanNameContracts(const ImageModel &image,
                                             const FunctionIndex &functions,
                                             const CodeRangeSet &ranges,
                                             const NameContractScanOptions &options)
    {
        Scanner scanner(image, functions, ranges, options);
        return scanner.Run();
    }
} // namespace nextdumper::analysis
