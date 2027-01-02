#include "nextdumper/analysis/NameContractScanner.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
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
        // 分析层按寄存器编号保存 Role，上限覆盖 ARM32 的 16 个与 ARM64 的 31 个通用寄存器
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

        const char *RoleName(RoleKind kind)
        {
            static constexpr const char *names[] = {"none", "input", "global", "block-index", "block-slot",
                                                    "block-pointer", "entry-index", "entry", "header", "length",
                                                    "text", "array-within", "array-entry-slot", "array-entry-pointer",
                                                    "array-index-field", "array-text"};
            const size_t index = static_cast<size_t>(kind);
            return index < std::size(names) ? names[index] : "invalid";
        }

        const char *InstructionName(InstructionKind kind)
        {
            static constexpr const char *names[] = {"other", "set-base", "add-imm", "add-shifted", "add-extended",
                                                    "load-literal", "load", "store", "load-pair", "store-pair",
                                                    "move-imm", "move-reg", "lsr", "asr", "sign-extend", "bitfield-insert",
                                                    "bitfield-extract", "and-imm", "test-bit", "call", "branch",
                                                    "conditional-branch", "return", "prologue", "if-then", "and-reg"};
            const size_t index = static_cast<size_t>(kind);
            return index < std::size(names) ? names[index] : "invalid";
        }

        std::string Hex(uint64_t value)
        {
            char buffer[2 + sizeof(value) * 2]{};
            char *cursor = buffer;
            *cursor++ = '0';
            *cursor++ = 'x';
            const auto converted = std::to_chars(cursor, buffer + sizeof(buffer), value, 16);
            if (converted.ec != std::errc{})
                return "0x?";
            return std::string(buffer, converted.ptr);
        }

        struct RoleSnapshot
        {
            RoleKind Kind = RoleKind::None;
            uint64_t InputId = 0;
            int32_t BlocksBit = -1;
            int32_t BlocksOffset = -1;
            int32_t EntryStride = 0;
            int32_t HeaderOffset = 0;
            int32_t StringOffset = 2;
            int32_t LengthShift = 0;
            uint16_t WideMask = 0;
            uint8_t Shift = 0;
            uint8_t AddressShift = 0;
            uint8_t Width = 0;
            uint8_t InputWidth = 0;
            uint8_t IndexViewWidth = 0;
            uint64_t IdMask = 0;
            bool IndexOriginsMatch = false;
            uintptr_t Global = 0;
            uintptr_t Address = 0;
            int Argument = -1;
            int IndexArgument = -1;
            int64_t Offset = 0;
            int64_t ResultOffset = 0;
            uint8_t ArgumentShift = 0;
            uint8_t IndexShift = 0;
            bool Dereference = false;
            bool PageBase = false;
            bool ValuePageBase = false;
            bool ScalarKnown = false;
            uint64_t Scalar = 0;
            uintptr_t GlobalSite = 0;
            uintptr_t BlockSlotSite = 0;
            uintptr_t TableLoadSite = 0;
            uintptr_t EntryIndexSite = 0;
            uintptr_t EntrySite = 0;
            uintptr_t HeaderSite = 0;
            uintptr_t LengthSite = 0;
            uintptr_t TestSite = 0;
            uintptr_t TextSite = 0;
        };

        struct TraceStep
        {
            uintptr_t Site = 0;
            uint32_t Raw = 0;
            InstructionKind Kind = InstructionKind::Other;
            int Dest = -1;
            int Dest2 = -1;
            int Base = -1;
            int Source = -1;
            int MemoryIndex = -1;
            uint64_t Value = 0;
            uint64_t ValueMask = UINT64_MAX;
            uint64_t Mask = 0;
            int64_t Offset = 0;
            uint8_t Length = 0;
            uint8_t OperandWidth = 0;
            uint8_t AccessWidth = 0;
            uint8_t Shift = 0;
            uint8_t MemoryIndexShift = 0;
            uint8_t Bit = 0;
            uint8_t BitWidth = 0;
            ShiftKind ShiftType = ShiftKind::None;
            ExtendKind Extend = ExtendKind::None;
            bool Conditional = false;
            bool ClobbersAll = false;
            bool WritesBack = false;
            bool SignExtends = false;
            bool Unprivileged = false;
            bool Composes = false;
            bool ExactAddress = false;
            bool AddressLike = false;
            bool SwitchesMode = false;
            bool BranchesOnTest = false;
            RoleSnapshot BaseBefore;
            RoleSnapshot SourceBefore;
            RoleSnapshot IndexBefore;
            RoleSnapshot DestBefore;
            RoleSnapshot Dest2Before;
            RoleSnapshot SourceAfter;
            RoleSnapshot IndexAfter;
            RoleSnapshot DestAfter;
            RoleSnapshot Dest2After;
            RoleSnapshot BaseAfter;
        };

        RoleSnapshot Snapshot(const Role &role)
        {
            return {role.Kind, role.InputId, role.BlocksBit, role.BlocksOffset, role.EntryStride,
                    role.HeaderOffset, role.StringOffset, role.LengthShift, role.WideMask,
                    role.Shift, role.AddressShift,
                    role.Width, role.InputWidth, role.IndexViewWidth, role.IdMask, role.IndexOriginsMatch,
                    role.Global, role.Value.Address, role.Value.Argument, role.Value.IndexArgument, role.Value.Offset,
                    role.Value.ResultOffset, role.Value.ArgumentShift, role.Value.IndexShift, role.Value.Dereference,
                    role.PageBase, role.Value.PageBase,
                    role.ScalarKnown, role.Scalar, role.GlobalSite, role.BlockSlotSite, role.TableLoadSite,
                    role.EntryIndexSite, role.EntrySite, role.HeaderSite, role.LengthSite, role.TestSite, role.TextSite};
        }

        std::string DescribeRole(const RoleSnapshot &role)
        {
            std::string value = RoleName(role.Kind);
            if (role.Kind == RoleKind::None)
                return value;
            value += "(id=" + std::to_string(role.InputId) + " bit=" + std::to_string(role.BlocksBit) +
                     " shift=" + std::to_string(role.Shift) + " addr_shift=" + std::to_string(role.AddressShift) +
                     " width=" + std::to_string(role.Width) + " input_width=" + std::to_string(role.InputWidth) +
                     " index_width=" + std::to_string(role.IndexViewWidth) +
                     " blocks_offset=" + std::to_string(role.BlocksOffset) +
                     " stride=" + std::to_string(role.EntryStride) +
                     " header_offset=" + std::to_string(role.HeaderOffset) +
                     " string_offset=" + std::to_string(role.StringOffset) +
                     " length_shift=" + std::to_string(role.LengthShift) +
                     " wide_mask=" + Hex(role.WideMask) + " id_mask=" + Hex(role.IdMask) +
                     " origin=" + std::to_string(role.IndexOriginsMatch) +
                     " arg=" + std::to_string(role.Argument) + " index_arg=" + std::to_string(role.IndexArgument) +
                     " arg_shift=" + std::to_string(role.ArgumentShift) + " index_shift=" + std::to_string(role.IndexShift) +
                     " offset=" + std::to_string(role.Offset) + " result_offset=" + std::to_string(role.ResultOffset) +
                     " deref=" + std::to_string(role.Dereference) + " page=" + std::to_string(role.PageBase) +
                     " value_page=" + std::to_string(role.ValuePageBase) + " scalar=" +
                     (role.ScalarKnown ? Hex(role.Scalar) : std::string("unknown"));
            if (role.Global != 0)
                value += " global=" + Hex(role.Global);
            if (role.Address != 0)
                value += " address=" + Hex(role.Address);
            if (role.GlobalSite != 0)
                value += " global_site=" + Hex(role.GlobalSite);
            if (role.BlockSlotSite != 0)
                value += " block_slot_site=" + Hex(role.BlockSlotSite);
            if (role.TableLoadSite != 0)
                value += " table_load_site=" + Hex(role.TableLoadSite);
            if (role.EntryIndexSite != 0)
                value += " entry_index_site=" + Hex(role.EntryIndexSite);
            if (role.EntrySite != 0)
                value += " entry_site=" + Hex(role.EntrySite);
            if (role.HeaderSite != 0)
                value += " header_site=" + Hex(role.HeaderSite);
            if (role.LengthSite != 0)
                value += " length_site=" + Hex(role.LengthSite);
            if (role.TestSite != 0)
                value += " test_site=" + Hex(role.TestSite);
            if (role.TextSite != 0)
                value += " text_site=" + Hex(role.TextSite);
            value += ")";
            return value;
        }

        std::string DescribeTraceStep(const TraceStep &step)
        {
            const auto registerName = [](int value)
            { return value < 0 ? std::string("-") : std::string("r") + std::to_string(value); };
            return "site=" + Hex(step.Site) + " raw=" + Hex(step.Raw) + " kind=" + InstructionName(step.Kind) +
                   " len=" + std::to_string(step.Length) + " d=" + registerName(step.Dest) +
                   " d2=" + registerName(step.Dest2) + " base=" + registerName(step.Base) +
                   " src=" + registerName(step.Source) + " index=" + registerName(step.MemoryIndex) +
                   " width=" + std::to_string(step.OperandWidth) + " access=" + std::to_string(step.AccessWidth) +
                   " shift=" + std::to_string(step.Shift) + " shift_type=" + std::to_string(static_cast<unsigned>(step.ShiftType)) +
                   " extend=" + std::to_string(static_cast<unsigned>(step.Extend)) +
                   " index_shift=" + std::to_string(step.MemoryIndexShift) + " offset=" + std::to_string(step.Offset) +
                   " value=" + Hex(step.Value) + " value_mask=" + Hex(step.ValueMask) + " mask=" + Hex(step.Mask) +
                   " bit=" + std::to_string(step.Bit) + " bit_width=" + std::to_string(step.BitWidth) +
                   " flags={cond:" + std::to_string(step.Conditional) + ",clobber:" +
                   std::to_string(step.ClobbersAll) + ",wb:" + std::to_string(step.WritesBack) +
                   ",sign:" + std::to_string(step.SignExtends) + ",unpriv:" +
                   std::to_string(step.Unprivileged) + ",compose:" + std::to_string(step.Composes) +
                   ",exact:" + std::to_string(step.ExactAddress) + ",address_like:" +
                   std::to_string(step.AddressLike) + ",switch:" + std::to_string(step.SwitchesMode) +
                   ",test_branch:" + std::to_string(step.BranchesOnTest) + "}" +
                   " roles_before={base:" + DescribeRole(step.BaseBefore) +
                   ";src:" + DescribeRole(step.SourceBefore) + ";index:" + DescribeRole(step.IndexBefore) +
                   ";dest:" + DescribeRole(step.DestBefore) + ";dest2:" + DescribeRole(step.Dest2Before) +
                   "} roles_after={src:" + DescribeRole(step.SourceAfter) + ";index:" + DescribeRole(step.IndexAfter) +
                   ";dest:" + DescribeRole(step.DestAfter) +
                   ";dest2:" + DescribeRole(step.Dest2After) + ";base:" + DescribeRole(step.BaseAfter) + "}";
        }

        struct FunctionProgress
        {
            uint64_t BaseInstructions = 0;
            uint64_t LiteralSlots = 0;
            uint64_t ArrayChunkShifts = 0;
            uint64_t BlockIndexRoles = 0;
            uint64_t EntryIndexRoles = 0;
            uint64_t BlockSlots = 0;
            uint64_t BlockPointerLoads = 0;
            uint64_t EntryCombineCandidates = 0;
            uint64_t ArrayChunkSlots = 0;
            uint64_t EntryAddresses = 0;
            uint64_t ArrayEntrySlots = 0;
            uint64_t ArrayEntryLoads = 0;
            uint64_t HeaderLoads = 0;
            uint64_t ArrayIndexLoads = 0;
            uint64_t RecordAttempts = 0;
            uint64_t ArrayRecordAttempts = 0;
        };

        struct PendingCodePath
        {
            uintptr_t Start = 0;
            std::vector<Role> Roles;
            uint8_t ItState = 0;
            int PendingLowRegister = -1;
            uint32_t PendingLowHalf = 0;
            std::vector<uintptr_t> VisitedAddresses;
        };

        struct InterproceduralPathStop
        {
            uintptr_t Site = 0;
            uintptr_t Target = 0;
            uint32_t Raw = 0;
            std::string Reason;
        };

        struct CodeCallWitnessContext
        {
            bool Active = false;
            uintptr_t CallerEntry = 0;
            uint64_t CallerBound = 0;
            CodeMode CallerMode = CodeMode::Unknown;
            CodeEvidenceConfidence CallerConfidence = CodeEvidenceConfidence::Unknown;
            uintptr_t CallSite = 0;
            uintptr_t CalleeEntry = 0;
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
                // 只在可信函数范围内探索有界的直接分支路径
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
                    std::vector<PendingCodePath> paths;
                    size_t scheduledPaths = 1;
                    bool functionControlFlowIncomplete = false;
                    paths.push_back({address, roles_, itState_, pendingLowRegister_, pendingLowHalf_, {}});
                    const auto enqueuePath = [&](uintptr_t target, const std::vector<Role> &roles,
                                                 uint8_t itState, int pendingLowRegister, uint32_t pendingLowHalf,
                                                 const std::vector<uintptr_t> &visitedAddresses)
                    {
                        if (target < entry.Start || target >= end)
                            return;
                        if (target % stride != 0)
                        {
                            result.ControlFlowIncomplete = true;
                            functionControlFlowIncomplete = true;
                            return;
                        }
                        if (std::find(visitedAddresses.begin(), visitedAddresses.end(), target) != visitedAddresses.end())
                        {
                            result.ControlFlowIncomplete = true;
                            functionControlFlowIncomplete = true;
                            return;
                        }
                        if (scheduledPaths >= kMaxControlFlowPathsPerFunction)
                        {
                            ++result.ControlFlowPathLimitHits;
                            result.ControlFlowIncomplete = true;
                            functionControlFlowIncomplete = true;
                            return;
                        }
                        ++scheduledPaths;
                        paths.push_back({target, roles, itState, pendingLowRegister, pendingLowHalf, visitedAddresses});
                    };

                    while (!paths.empty() && !result.BudgetExhausted)
                    {
                        PendingCodePath path = std::move(paths.back());
                        paths.pop_back();
                        roles_ = std::move(path.Roles);
                        itState_ = path.ItState;
                        pendingLowRegister_ = path.PendingLowRegister;
                        pendingLowHalf_ = path.PendingLowHalf;
                        uintptr_t address = path.Start;
                        const uintptr_t coveredStart = address;
                        ++result.ControlFlowPaths;
                        const FunctionProgress progressAtPath = CurrentProgress();
                        const uint64_t instructionsAtPath = result.Instructions;
                        BeginFunctionTrace(progressAtPath);
                        while (address < end)
                        {
                            if (result.Instructions >= options_.MaxInstructions)
                            {
                                result.BudgetExhausted = true;
                                RecordStop(result, "instruction-budget", entry, address, nullptr, nullptr);
                                break;
                            }
                            const size_t available = static_cast<size_t>(std::min<uint64_t>(maxBytes, end - address));
                            if (available < stride)
                            {
                                ++result.ExtentTruncatedSegments;
                                RecordStop(result, "extent-short-instruction", entry, address, nullptr, nullptr);
                                break;
                            }
                            const uint8_t *bytes = window.At(address, available);
                            if (!bytes)
                            {
                                ++result.ReadTruncatedSegments;
                                RecordStop(result, "read-truncated", entry, address, nullptr, nullptr);
                                break;
                            }

                            Instruction instruction;
                            if (!decoder_->Decode(bytes, available, address, instruction))
                            {
                                ++result.DecodeTruncatedSegments;
                                result.RecoveredAfterDecodeFailures += startIndex + 1 < starts.size();
                                RecordStop(result, "decode-failed", entry, address, nullptr, bytes);
                                break;
                            }

                            const uint32_t length = instruction.Length;
                            if (length < stride || length > available || length % stride != 0)
                            {
                                ++result.ExtentTruncatedSegments;
                                RecordStop(result, "invalid-instruction-length", entry, address, &instruction, bytes);
                                break;
                            }
                            if (entry.Mode == CodeMode::Thumb && length == 4 &&
                                (static_cast<uint16_t>(bytes[0]) | (static_cast<uint16_t>(bytes[1]) << 8u)) == 0xE92Du)
                            {
                                if (instruction.Kind == InstructionKind::Store && instruction.Base == 13 &&
                                    instruction.bWritesBackBase && !instruction.bClobbersAll)
                                    ++recognition_.Thumb32PushDecoded;
                                else
                                    ++recognition_.Thumb32PushNotDecoded;
                            }
                            ++result.Instructions;
                            path.VisitedAddresses.push_back(address);
                            const size_t traceStep = BeginTraceStep(instruction, address, bytes);
                            if (instruction.bClobbersAll)
                            {
                                ++result.DecodeTruncatedSegments;
                                result.RecoveredAfterDecodeFailures += startIndex + 1 < starts.size();
                                CompleteTraceStep(traceStep);
                                RecordStop(result, "unknown-clobber", entry, address, &instruction, bytes);
                                break;
                            }

                            const bool branch = instruction.Kind == InstructionKind::Branch ||
                                                instruction.Kind == InstructionKind::ConditionalBranch;
                            if (branch && !instruction.bSwitchesMode && instruction.Value != 0 &&
                                instruction.Value <= UINTPTR_MAX)
                            {
                                const bool conditional = instruction.bConditional ||
                                                         instruction.Kind == InstructionKind::ConditionalBranch;
                                const uintptr_t fallthrough = address + length;
                                enqueuePath(static_cast<uintptr_t>(instruction.Value), roles_, itState_,
                                            pendingLowRegister_, pendingLowHalf_, path.VisitedAddresses);
                                if (conditional)
                                    enqueuePath(fallthrough, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                                path.VisitedAddresses);
                                ++result.BasicBlockStops;
                                address = fallthrough;
                                CompleteTraceStep(traceStep);
                                RecordStop(result, conditional ? "conditional-control" : "branch-or-return",
                                           entry, address - length, &instruction, bytes);
                                break;
                            }
                            if (branch || instruction.Kind == InstructionKind::Return)
                            {
                                if (instruction.bConditional)
                                {
                                    const uintptr_t fallthrough = address + length;
                                    enqueuePath(fallthrough, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                                path.VisitedAddresses);
                                }
                                else if (branch)
                                    result.ControlFlowIncomplete = true;
                                ++result.BasicBlockStops;
                                address += length;
                                CompleteTraceStep(traceStep);
                                RecordStop(result, instruction.bConditional ? "conditional-control" : "branch-or-return",
                                           entry, address - length, &instruction, bytes);
                                break;
                            }
                            if (instruction.bConditional &&
                                (instruction.Kind == InstructionKind::Call || instruction.bSwitchesMode ||
                                 instruction.bBranchesOnTest))
                            {
                                const uintptr_t fallthrough = address + length;
                                enqueuePath(fallthrough, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                            path.VisitedAddresses);
                                result.ControlFlowIncomplete = true;
                                ++result.BasicBlockStops;
                                if (entry.Mode == CodeMode::Arm32)
                                    ++recognition_.Arm32PredicatedControlStops;
                                address += length;
                                CompleteTraceStep(traceStep);
                                RecordStop(result, "conditional-control", entry, address - length, &instruction, bytes);
                                break;
                            }
                            const int pc = decoder_->ProgramCounter();
                            if (pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc))
                            {
                                if (instruction.bConditional)
                                {
                                    const uintptr_t fallthrough = address + length;
                                    enqueuePath(fallthrough, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                                path.VisitedAddresses);
                                }
                                result.ControlFlowIncomplete = true;
                                ++result.BasicBlockStops;
                                address += length;
                                CompleteTraceStep(traceStep);
                                RecordStop(result, "pc-write", entry, address - length, &instruction, bytes);
                                break;
                            }
                            lastCallSummarized_ = false;
                            Process(instruction, address);
                            if (entry.Mode == CodeMode::Arm32 && instruction.bConditional)
                                ++recognition_.Arm32PredicatedInstructionsProcessed;
                            if (result.Instructions >= options_.MaxInstructions)
                                result.BudgetExhausted = true;
                            CompleteTraceStep(traceStep);
                            address += length;
                            if (instruction.Kind == InstructionKind::IfThen)
                            {
                                ++result.BasicBlockStops;
                                RecordStop(result, "if-then", entry, address - length, &instruction, bytes);
                                break;
                            }
                            if (instruction.bSwitchesMode)
                            {
                                result.ControlFlowIncomplete = true;
                                ++result.BasicBlockStops;
                                RecordStop(result, "mode-switch", entry, address - length, &instruction, bytes);
                                break;
                            }
                            if (instruction.bBranchesOnTest)
                            {
                                result.ControlFlowIncomplete = true;
                                ++result.BasicBlockStops;
                                RecordStop(result, "branch-on-test", entry, address - length, &instruction, bytes);
                                break;
                            }
                            if (instruction.Kind == InstructionKind::Call && !lastCallSummarized_)
                            {
                                ++result.BasicBlockStops;
                                RecordStop(result, "unsummarized-call", entry, address - length, &instruction, bytes);
                                break;
                            }
                            if (address >= end && !result.BudgetExhausted)
                                RecordStop(result, "entry-bound", entry, address, nullptr, nullptr);
                            if (result.BudgetExhausted)
                            {
                                RecordStop(result, "instruction-budget", entry, address, nullptr, nullptr);
                                break;
                            }
                        }
                        if (address > coveredStart)
                            result.DecodedBytes += address - coveredStart;
                        if (address < end)
                            result.UnvisitedEntryBytes += end - address;
                        ConsiderFunctionTrace(entry, progressAtPath, result.Instructions - instructionsAtPath,
                                              address, result);
                        if (result.BudgetExhausted)
                            break;
                    }
                    functionEntryTrusted_ = false;
                    if (functionControlFlowIncomplete)
                    {
                        contracts_.erase(std::remove_if(contracts_.begin(), contracts_.end(), [&](const auto &contract)
                                                        { return !contract.Complete() &&
                                                                 std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                                                             [&](const EvidenceStep &step)
                                                                             {
                                                                                 return step.Kind == EvidenceKind::FunctionEntryWitness &&
                                                                                        step.Site == functionStart_;
                                                                             }); }),
                                         contracts_.end());
                    }
                }

                result.FetchedBytes = window.BytesFetched();
                result.Recognition = recognition_;
                result.Contracts = std::move(contracts_);
                result.RootHints = std::move(rootHints_);
                result.InterproceduralWitnessDiagnostics.reserve(interproceduralDiagnostics_.size());
                for (auto &diagnostic : interproceduralDiagnostics_)
                    result.InterproceduralWitnessDiagnostics.push_back(std::move(diagnostic.second));
                result.InterproceduralWitnessDiagnosticsOmitted = interproceduralDiagnosticsOmitted_;
                return result;
            }

        private:
            static constexpr size_t kMaxControlFlowPathsPerFunction = 16;
            static constexpr size_t kMaxDiagnosticTraces = 8;
            static constexpr size_t kMaxTraceSteps = 32;
            static constexpr size_t kMaxPrefaceSteps = 8;
            static constexpr size_t kMaxStopSamples = 32;
            static constexpr size_t kMaxInterproceduralDiagnosticSamples = 32;
            static constexpr size_t kNoTraceStep = static_cast<size_t>(-1);
            static constexpr size_t kPrefaceTraceBit = size_t{1} << (sizeof(size_t) * 8u - 1u);

            static bool IsTrackedRole(RoleKind kind)
            {
                return kind == RoleKind::Global || kind == RoleKind::BlockIndex || kind == RoleKind::BlockSlot ||
                       kind == RoleKind::BlockPointer || kind == RoleKind::EntryIndex || kind == RoleKind::Entry ||
                       kind == RoleKind::Header || kind == RoleKind::ArrayWithin || kind == RoleKind::ArrayEntrySlot ||
                       kind == RoleKind::ArrayEntryPointer || kind == RoleKind::ArrayIndexField || kind == RoleKind::ArrayText;
            }

            static bool IsFlowRole(RoleKind kind)
            {
                return kind == RoleKind::BlockIndex || kind == RoleKind::BlockSlot || kind == RoleKind::BlockPointer ||
                       kind == RoleKind::EntryIndex || kind == RoleKind::Entry || kind == RoleKind::Header ||
                       kind == RoleKind::Length || kind == RoleKind::ArrayWithin || kind == RoleKind::ArrayEntrySlot ||
                       kind == RoleKind::ArrayEntryPointer || kind == RoleKind::ArrayIndexField || kind == RoleKind::ArrayText;
            }

            FunctionProgress RawProgress() const
            {
                return {recognition_.BaseInstructions, recognition_.LiteralSlots, recognition_.ArrayChunkShifts,
                        recognition_.BlockIndexRoles, recognition_.EntryIndexRoles, recognition_.BlockSlots,
                        recognition_.BlockPointerLoads, recognition_.EntryCombineCandidates,
                        recognition_.ArrayChunkSlots, recognition_.EntryAddresses,
                        recognition_.ArrayEntrySlots, recognition_.ArrayEntryLoads, recognition_.HeaderLoads,
                        recognition_.ArrayIndexLoads, recognition_.RecordAttempts, recognition_.ArrayRecordAttempts};
            }

            FunctionProgress CurrentProgress() const
            {
                FunctionProgress current = RawProgress();
                current.BaseInstructions -= interproceduralProgress_.BaseInstructions;
                current.LiteralSlots -= interproceduralProgress_.LiteralSlots;
                current.ArrayChunkShifts -= interproceduralProgress_.ArrayChunkShifts;
                current.BlockIndexRoles -= interproceduralProgress_.BlockIndexRoles;
                current.EntryIndexRoles -= interproceduralProgress_.EntryIndexRoles;
                current.BlockSlots -= interproceduralProgress_.BlockSlots;
                current.BlockPointerLoads -= interproceduralProgress_.BlockPointerLoads;
                current.EntryCombineCandidates -= interproceduralProgress_.EntryCombineCandidates;
                current.ArrayChunkSlots -= interproceduralProgress_.ArrayChunkSlots;
                current.EntryAddresses -= interproceduralProgress_.EntryAddresses;
                current.ArrayEntrySlots -= interproceduralProgress_.ArrayEntrySlots;
                current.ArrayEntryLoads -= interproceduralProgress_.ArrayEntryLoads;
                current.HeaderLoads -= interproceduralProgress_.HeaderLoads;
                current.ArrayIndexLoads -= interproceduralProgress_.ArrayIndexLoads;
                current.RecordAttempts -= interproceduralProgress_.RecordAttempts;
                current.ArrayRecordAttempts -= interproceduralProgress_.ArrayRecordAttempts;
                return current;
            }

            void AccumulateInterproceduralProgress(const FunctionProgress &before)
            {
                const FunctionProgress after = RawProgress();
                interproceduralProgress_.BaseInstructions += ProgressDelta(after.BaseInstructions, before.BaseInstructions);
                interproceduralProgress_.LiteralSlots += ProgressDelta(after.LiteralSlots, before.LiteralSlots);
                interproceduralProgress_.ArrayChunkShifts += ProgressDelta(after.ArrayChunkShifts, before.ArrayChunkShifts);
                interproceduralProgress_.BlockIndexRoles += ProgressDelta(after.BlockIndexRoles, before.BlockIndexRoles);
                interproceduralProgress_.EntryIndexRoles += ProgressDelta(after.EntryIndexRoles, before.EntryIndexRoles);
                interproceduralProgress_.BlockSlots += ProgressDelta(after.BlockSlots, before.BlockSlots);
                interproceduralProgress_.BlockPointerLoads += ProgressDelta(after.BlockPointerLoads, before.BlockPointerLoads);
                interproceduralProgress_.EntryCombineCandidates +=
                    ProgressDelta(after.EntryCombineCandidates, before.EntryCombineCandidates);
                interproceduralProgress_.ArrayChunkSlots += ProgressDelta(after.ArrayChunkSlots, before.ArrayChunkSlots);
                interproceduralProgress_.EntryAddresses += ProgressDelta(after.EntryAddresses, before.EntryAddresses);
                interproceduralProgress_.ArrayEntrySlots += ProgressDelta(after.ArrayEntrySlots, before.ArrayEntrySlots);
                interproceduralProgress_.ArrayEntryLoads += ProgressDelta(after.ArrayEntryLoads, before.ArrayEntryLoads);
                interproceduralProgress_.HeaderLoads += ProgressDelta(after.HeaderLoads, before.HeaderLoads);
                interproceduralProgress_.ArrayIndexLoads += ProgressDelta(after.ArrayIndexLoads, before.ArrayIndexLoads);
                interproceduralProgress_.RecordAttempts += ProgressDelta(after.RecordAttempts, before.RecordAttempts);
                interproceduralProgress_.ArrayRecordAttempts +=
                    ProgressDelta(after.ArrayRecordAttempts, before.ArrayRecordAttempts);
            }

            static uint64_t ProgressDelta(uint64_t value, uint64_t before)
            {
                return value >= before ? value - before : 0;
            }

            static uint64_t ProgressStage(const FunctionProgress &current, const FunctionProgress &before)
            {
                if (ProgressDelta(current.RecordAttempts, before.RecordAttempts) != 0 ||
                    ProgressDelta(current.ArrayRecordAttempts, before.ArrayRecordAttempts) != 0)
                    return 8;
                if (ProgressDelta(current.HeaderLoads, before.HeaderLoads) != 0 ||
                    ProgressDelta(current.ArrayIndexLoads, before.ArrayIndexLoads) != 0)
                    return 7;
                if (ProgressDelta(current.EntryAddresses, before.EntryAddresses) != 0 ||
                    ProgressDelta(current.ArrayEntrySlots, before.ArrayEntrySlots) != 0 ||
                    ProgressDelta(current.ArrayEntryLoads, before.ArrayEntryLoads) != 0)
                    return 6;
                if (ProgressDelta(current.BlockPointerLoads, before.BlockPointerLoads) != 0 ||
                    ProgressDelta(current.EntryCombineCandidates, before.EntryCombineCandidates) != 0)
                    return 5;
                if (ProgressDelta(current.BlockSlots, before.BlockSlots) != 0 ||
                    ProgressDelta(current.ArrayChunkSlots, before.ArrayChunkSlots) != 0)
                    return 4;
                if (ProgressDelta(current.BlockIndexRoles, before.BlockIndexRoles) != 0 ||
                    ProgressDelta(current.EntryIndexRoles, before.EntryIndexRoles) != 0)
                    return 3;
                if (ProgressDelta(current.ArrayChunkShifts, before.ArrayChunkShifts) != 0)
                    return 2;
                if (ProgressDelta(current.BaseInstructions, before.BaseInstructions) != 0 ||
                    ProgressDelta(current.LiteralSlots, before.LiteralSlots) != 0)
                    return 1;
                return 0;
            }

            void BeginFunctionTrace(const FunctionProgress &progress)
            {
                traceActive_ = false;
                traceStage_ = 0;
                traceSteps_.clear();
                preTraceCount_ = 0;
                preTraceWrite_ = 0;
                traceStopReason_ = "entry-bound";
                traceStopSite_ = 0;
                traceProgressAtStart_ = progress;
            }

            static bool TraceRelevantKind(InstructionKind kind)
            {
                switch (kind)
                {
                case InstructionKind::SetBase:
                case InstructionKind::AddImmediate:
                case InstructionKind::AddShiftedRegister:
                case InstructionKind::AddExtendedRegister:
                case InstructionKind::LoadLiteral:
                case InstructionKind::Load:
                case InstructionKind::Store:
                case InstructionKind::MoveImmediate:
                case InstructionKind::MoveRegister:
                case InstructionKind::LogicalShiftRight:
                case InstructionKind::ArithmeticShiftRight:
                case InstructionKind::BitfieldInsert:
                case InstructionKind::BitfieldExtract:
                case InstructionKind::AndImmediate:
                case InstructionKind::AndRegister:
                case InstructionKind::TestBit:
                case InstructionKind::Call:
                case InstructionKind::Branch:
                case InstructionKind::ConditionalBranch:
                case InstructionKind::Return:
                case InstructionKind::IfThen:
                    return true;
                case InstructionKind::Other:
                case InstructionKind::LoadPair:
                case InstructionKind::StorePair:
                case InstructionKind::SignExtend:
                case InstructionKind::Prologue:
                    return false;
                }
                return false;
            }

            static bool TraceStartKind(InstructionKind kind)
            {
                switch (kind)
                {
                case InstructionKind::SetBase:
                case InstructionKind::AddImmediate:
                case InstructionKind::AddShiftedRegister:
                case InstructionKind::AddExtendedRegister:
                case InstructionKind::LoadLiteral:
                case InstructionKind::MoveImmediate:
                case InstructionKind::MoveRegister:
                case InstructionKind::LogicalShiftRight:
                case InstructionKind::ArithmeticShiftRight:
                case InstructionKind::BitfieldInsert:
                case InstructionKind::BitfieldExtract:
                case InstructionKind::AndImmediate:
                case InstructionKind::AndRegister:
                    return true;
                case InstructionKind::Other:
                case InstructionKind::Load:
                case InstructionKind::Store:
                case InstructionKind::LoadPair:
                case InstructionKind::StorePair:
                case InstructionKind::SignExtend:
                case InstructionKind::TestBit:
                case InstructionKind::Call:
                case InstructionKind::Branch:
                case InstructionKind::ConditionalBranch:
                case InstructionKind::Return:
                case InstructionKind::Prologue:
                case InstructionKind::IfThen:
                    return false;
                }
                return false;
            }

            bool HasTraceRole(int reg) const
            {
                if (reg < 0 || static_cast<size_t>(reg) >= roles_.size())
                    return false;
                const Role &role = roles_[static_cast<size_t>(reg)];
                return role.Kind != RoleKind::None &&
                       (role.Kind != RoleKind::Input || role.ScalarKnown || role.Value.IndexArgument >= 0);
            }

            size_t BeginTraceStep(const Instruction &instruction, uintptr_t site, const uint8_t *bytes)
            {
                if (interproceduralScan_)
                    return kNoTraceStep;
                if (traceActive_ && traceSteps_.size() >= kMaxTraceSteps)
                    return kNoTraceStep;
                const bool startsTrace = TraceStartKind(instruction.Kind);
                const bool relevantActiveStep = traceActive_ && TraceRelevantKind(instruction.Kind);
                bool hasRole = false;
                if (!startsTrace && !relevantActiveStep)
                {
                    if (instruction.Kind == InstructionKind::Load || instruction.Kind == InstructionKind::Store)
                        hasRole = HasTraceRole(instruction.Base) || HasTraceRole(instruction.Dest);
                    else if (instruction.Kind == InstructionKind::Other ||
                             instruction.Kind == InstructionKind::SignExtend ||
                             instruction.Kind == InstructionKind::LoadPair ||
                             instruction.Kind == InstructionKind::StorePair)
                        hasRole = HasTraceRole(instruction.Base) || HasTraceRole(instruction.Source) ||
                                  HasTraceRole(instruction.Dest) || HasTraceRole(instruction.Dest2);
                    else
                        hasRole = HasTraceRole(instruction.Base) || HasTraceRole(instruction.Source) ||
                                  HasTraceRole(instruction.Dest);
                }
                if (!startsTrace && !relevantActiveStep && !hasRole)
                    return kNoTraceStep;

                TraceStep step;
                step.Site = site;
                if (bytes)
                {
                    const size_t rawLength = std::min<size_t>(instruction.Length, sizeof(step.Raw));
                    for (size_t index = 0; index < rawLength; ++index)
                        step.Raw |= static_cast<uint32_t>(bytes[index]) << (index * 8u);
                }
                step.Kind = instruction.Kind;
                step.Dest = instruction.Dest;
                step.Dest2 = instruction.Dest2;
                step.Base = instruction.Base;
                step.Source = instruction.Source;
                step.MemoryIndex = instruction.MemoryIndex;
                step.Value = instruction.Value;
                step.ValueMask = instruction.ValueMask;
                step.Mask = instruction.Mask;
                step.Offset = instruction.Offset;
                step.Length = instruction.Length;
                step.OperandWidth = instruction.OperandWidth;
                step.AccessWidth = instruction.AccessWidth;
                step.Shift = instruction.Shift;
                step.MemoryIndexShift = instruction.MemoryIndexShift;
                step.Bit = instruction.Bit;
                step.BitWidth = instruction.BitWidth;
                step.ShiftType = instruction.ShiftType;
                step.Extend = instruction.Extend;
                step.Conditional = instruction.bConditional;
                step.ClobbersAll = instruction.bClobbersAll;
                step.WritesBack = instruction.bWritesBackBase;
                step.SignExtends = instruction.bSignExtends;
                step.Unprivileged = instruction.bUnprivilegedAccess;
                step.Composes = instruction.bComposes;
                step.ExactAddress = instruction.bExactAddress;
                step.AddressLike = instruction.bAddressLike;
                step.SwitchesMode = instruction.bSwitchesMode;
                step.BranchesOnTest = instruction.bBranchesOnTest;
                step.BaseBefore = Snapshot(CopyRole(instruction.Base));
                step.SourceBefore = Snapshot(CopyRole(instruction.Source));
                step.IndexBefore = Snapshot(CopyRole(instruction.MemoryIndex));
                step.DestBefore = Snapshot(CopyRole(instruction.Dest));
                step.Dest2Before = Snapshot(CopyRole(instruction.Dest2));
                if (traceActive_)
                {
                    traceSteps_.push_back(std::move(step));
                    return traceSteps_.size() - 1;
                }
                const size_t slot = preTraceWrite_;
                preTraceSteps_[slot] = std::move(step);
                preTraceWrite_ = (preTraceWrite_ + 1) % kMaxPrefaceSteps;
                preTraceCount_ = std::min(preTraceCount_ + 1, kMaxPrefaceSteps);
                return kPrefaceTraceBit | slot;
            }

            void CompleteTraceStep(size_t index)
            {
                if (interproceduralScan_ || index == kNoTraceStep)
                    return;
                const bool preface = (index & kPrefaceTraceBit) != 0;
                const size_t stepIndex = index & ~kPrefaceTraceBit;
                if ((!preface && stepIndex >= traceSteps_.size()) || (preface && stepIndex >= kMaxPrefaceSteps))
                    return;
                TraceStep &step = preface ? preTraceSteps_[stepIndex] : traceSteps_[stepIndex];
                step.SourceAfter = Snapshot(CopyRole(step.Source));
                step.IndexAfter = Snapshot(CopyRole(step.MemoryIndex));
                step.DestAfter = Snapshot(CopyRole(step.Dest));
                step.Dest2After = Snapshot(CopyRole(step.Dest2));
                step.BaseAfter = Snapshot(CopyRole(step.Base));
                traceStage_ = std::max(traceStage_, ProgressStage(CurrentProgress(), traceProgressAtStart_));
                if (!traceActive_ && traceStage_ != 0)
                {
                    traceActive_ = true;
                    traceSteps_.clear();
                    const size_t oldest = preTraceCount_ == kMaxPrefaceSteps ? preTraceWrite_ : 0;
                    for (size_t offset = 0; offset < preTraceCount_; ++offset)
                        traceSteps_.push_back(preTraceSteps_[(oldest + offset) % kMaxPrefaceSteps]);
                    preTraceCount_ = 0;
                    preTraceWrite_ = 0;
                }
            }

            void ConsiderFunctionTrace(const FunctionRange &entry, const FunctionProgress &before,
                                       uint64_t instructions, uintptr_t stopAddress, NameContractScanResult &result)
            {
                const uint64_t stage = std::max(traceStage_, ProgressStage(CurrentProgress(), before));
                if (stage == 0 || traceSteps_.empty())
                    return;
                NameContractDiagnosticTrace trace;
                trace.Stage = stage;
                const auto progress = CurrentProgress();
                const uint64_t records = ProgressDelta(progress.RecordAttempts, before.RecordAttempts) +
                                         ProgressDelta(progress.ArrayRecordAttempts, before.ArrayRecordAttempts);
                const uint64_t headers = ProgressDelta(progress.HeaderLoads, before.HeaderLoads) +
                                         ProgressDelta(progress.ArrayIndexLoads, before.ArrayIndexLoads);
                const uint64_t entries = ProgressDelta(progress.EntryAddresses, before.EntryAddresses) +
                                         ProgressDelta(progress.ArrayEntrySlots, before.ArrayEntrySlots) +
                                         ProgressDelta(progress.ArrayEntryLoads, before.ArrayEntryLoads);
                const uint64_t blocks = ProgressDelta(progress.BlockSlots, before.BlockSlots) +
                                        ProgressDelta(progress.ArrayChunkSlots, before.ArrayChunkSlots);
                const uint64_t shifts = ProgressDelta(progress.ArrayChunkShifts, before.ArrayChunkShifts);
                const auto bounded = [](uint64_t value)
                { return std::min<uint64_t>(value, 100000); };
                trace.Score = bounded(records) * 1000000000000ull + bounded(headers) * 10000000000ull +
                              bounded(entries) * 100000000ull + bounded(blocks) * 1000000ull + bounded(shifts) * 10000ull +
                              bounded(ProgressDelta(progress.LiteralSlots, before.LiteralSlots));
                const auto local = [&](uint64_t value, uint64_t baseline)
                { return std::to_string(ProgressDelta(value, baseline)); };
                trace.Summary = "entry=" + Hex(entry.Start) + " end=" + Hex(entry.End) +
                                " mode=" + CodeModeName(entry.Mode) + " source=" + entry.Source +
                                " confidence=" + CodeEvidenceConfidenceName(entry.Confidence) +
                                " precise=" + std::to_string(entry.ExtentPrecise) + " stage=" +
                                std::to_string(stage) + " score=" + std::to_string(trace.Score) +
                                " local={base:" + local(progress.BaseInstructions, before.BaseInstructions) +
                                ",literal:" + local(progress.LiteralSlots, before.LiteralSlots) +
                                ",chunk_shift:" + local(progress.ArrayChunkShifts, before.ArrayChunkShifts) +
                                ",block_index:" + local(progress.BlockIndexRoles, before.BlockIndexRoles) +
                                ",entry_index:" + local(progress.EntryIndexRoles, before.EntryIndexRoles) +
                                ",block_slot:" + local(progress.BlockSlots, before.BlockSlots) +
                                ",block_ptr_load:" + local(progress.BlockPointerLoads, before.BlockPointerLoads) +
                                ",entry_pair:" + local(progress.EntryCombineCandidates, before.EntryCombineCandidates) +
                                ",entry_addr:" + local(progress.EntryAddresses, before.EntryAddresses) +
                                ",header:" + local(progress.HeaderLoads, before.HeaderLoads) +
                                ",record:" + local(progress.RecordAttempts, before.RecordAttempts) + "}" +
                                " stop=" + traceStopReason_ + " stop_site=" + Hex(traceStopSite_ != 0 ? traceStopSite_ : stopAddress) +
                                " bb_instructions=" + std::to_string(instructions) +
                                " bb_bytes=" + std::to_string(stopAddress >= entry.Start ? stopAddress - entry.Start : 0) +
                                " trace_steps=" + std::to_string(traceSteps_.size());
                for (const TraceStep &step : traceSteps_)
                    trace.Steps.push_back(DescribeTraceStep(step));

                const size_t sameMode = static_cast<size_t>(std::count_if(
                    result.DiagnosticTraces.begin(), result.DiagnosticTraces.end(), [&](const auto &existing)
                    { return existing.Summary.find("mode=" + std::string(CodeModeName(entry.Mode)) + " source=") !=
                             std::string::npos; }));
                if (result.DiagnosticTraces.size() < kMaxDiagnosticTraces && sameMode < kMaxDiagnosticTraces / 2)
                {
                    result.DiagnosticTraces.push_back(std::move(trace));
                    return;
                }
                auto replace = result.DiagnosticTraces.end();
                for (auto current = result.DiagnosticTraces.begin(); current != result.DiagnosticTraces.end(); ++current)
                {
                    const bool same = current->Summary.find("mode=" + std::string(CodeModeName(entry.Mode)) + " source=") !=
                                      std::string::npos;
                    if (sameMode >= kMaxDiagnosticTraces / 2 && !same)
                        continue;
                    if (replace == result.DiagnosticTraces.end() || current->Stage < replace->Stage ||
                        (current->Stage == replace->Stage && current->Score < replace->Score))
                        replace = current;
                }
                if (replace != result.DiagnosticTraces.end() &&
                    (trace.Stage > replace->Stage || (trace.Stage == replace->Stage && trace.Score > replace->Score)))
                    *replace = std::move(trace);
            }

            void RecordStop(NameContractScanResult &result, const char *reason, const FunctionRange &entry,
                            uintptr_t site, const Instruction *instruction, const uint8_t *bytes)
            {
                traceStopReason_ = reason;
                traceStopSite_ = site;
                ++result.BasicBlockStopReasons[reason];
                size_t &samplesForReason = stopSamplesPerReason_[reason];
                if (samplesForReason >= 2 || result.BasicBlockStopSamples.size() >= kMaxStopSamples)
                    return;
                ++samplesForReason;
                std::string sample = "entry=" + Hex(entry.Start) + " mode=" + CodeModeName(entry.Mode) +
                                     " end=" + Hex(entry.End) + " precise=" + std::to_string(entry.ExtentPrecise) +
                                     " source=" + entry.Source + " confidence=" +
                                     CodeEvidenceConfidenceName(entry.Confidence) + " stop=" + reason +
                                     " site=" + Hex(site);
                if (instruction)
                {
                    TraceStep step;
                    step.Site = site;
                    step.Kind = instruction->Kind;
                    step.Length = instruction->Length;
                    if (bytes)
                    {
                        for (size_t index = 0; index < std::min<size_t>(instruction->Length, sizeof(step.Raw)); ++index)
                            step.Raw |= static_cast<uint32_t>(bytes[index]) << (index * 8u);
                    }
                    sample += " raw=" + Hex(step.Raw) + " kind=" + InstructionName(step.Kind) +
                              " clobbers_all=" + std::to_string(instruction->bClobbersAll) +
                              " conditional=" + std::to_string(instruction->bConditional) +
                              " writes_back=" + std::to_string(instruction->bWritesBackBase) +
                              " switches_mode=" + std::to_string(instruction->bSwitchesMode) +
                              " d=" + std::to_string(instruction->Dest) + " d2=" + std::to_string(instruction->Dest2) +
                              " base=" + std::to_string(instruction->Base) + " src=" + std::to_string(instruction->Source) +
                              " index=" + std::to_string(instruction->MemoryIndex) +
                              " width=" + std::to_string(instruction->OperandWidth) +
                              " access=" + std::to_string(instruction->AccessWidth) +
                              " shift=" + std::to_string(instruction->Shift) + " offset=" +
                              std::to_string(instruction->Offset);
                }
                else if (bytes && decoder_)
                {
                    uint32_t raw = 0;
                    for (size_t index = 0; index < std::min<size_t>(decoder_->Stride(), sizeof(raw)); ++index)
                        raw |= static_cast<uint32_t>(bytes[index]) << (index * 8u);
                    sample += " raw=" + Hex(raw) + " decoder_stride=" + std::to_string(decoder_->Stride());
                }
                size_t liveRoleCount = 0;
                for (size_t reg = 0; reg < roles_.size() && liveRoleCount < 8; ++reg)
                {
                    if (roles_[reg].Kind == RoleKind::None)
                        continue;
                    sample += " live_r" + std::to_string(reg) + "=" + DescribeRole(Snapshot(roles_[reg]));
                    ++liveRoleCount;
                }
                result.BasicBlockStopSamples.push_back(std::move(sample));
            }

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
                    const RoleKind previous = roles_[static_cast<size_t>(reg)].Kind;
                    if (IsTrackedRole(previous) && previous != assigned.Kind)
                    {
                        ++recognition_.TrackedRoleOverwrites;
                    }
                    if (previous != assigned.Kind && (IsFlowRole(previous) || IsFlowRole(assigned.Kind)))
                    {
                        ++recognition_.RoleTransitions[std::string(RoleName(previous)) + "->" + RoleName(assigned.Kind)];
                    }
                    if (previous != assigned.Kind && assigned.Kind == RoleKind::BlockIndex)
                        ++recognition_.BlockIndexRoles;
                    if (previous != assigned.Kind && assigned.Kind == RoleKind::EntryIndex)
                        ++recognition_.EntryIndexRoles;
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

            void UpdateEntryHeaderAliases(const Role &header)
            {
                if (header.EntrySite == 0)
                    return;
                for (Role &role : roles_)
                {
                    if (role.Kind != RoleKind::Entry || role.EntrySite != header.EntrySite ||
                        role.BlocksOffset != header.BlocksOffset || role.BlocksBit != header.BlocksBit ||
                        role.EntryStride != header.EntryStride)
                        continue;
                    role.HeaderOffset = header.HeaderOffset;
                    role.StringOffset = header.StringOffset;
                    role.LengthShift = header.LengthShift;
                    role.LengthSite = header.LengthSite;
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
                {
                    ++recognition_.AccessorResults["cache-hit"];
                    return cached->second;
                }
                FunctionRange function;
                if (!functions_.GetEntry(target, function) || !function.CanUseForContract() ||
                    !image_.Module().IsExecutable(target))
                {
                    ++recognition_.UntrustedAccessorEntries;
                    ++recognition_.AccessorResults["untrusted-entry"];
                    return {};
                }
                const uint64_t end = EntryCodeLimit(function);
                if (end <= target)
                {
                    ++recognition_.AccessorResults["empty-entry-range"];
                    return {};
                }
                if (accessorSummaries_.size() >= options_.MaxAccessorSummaries)
                {
                    recognition_.AccessorLimitHits = 1;
                    ++recognition_.AccessorResults["summary-limit"];
                    return {};
                }
                // 缓存失败结果，避免同一复杂函数被每个调用点重新解码
                auto [summary, inserted] = accessorSummaries_.emplace(target, PointerValue{});
                (void)inserted;
                const auto decoder = CreateInstructionDecoder(image_.Module().architecture, function.Mode);
                if (!decoder || decoder->RegisterCount() > kMaxTrackedRegisters)
                {
                    ++recognition_.AccessorResults["decoder-unavailable"];
                    return {};
                }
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
                    {
                        ++recognition_.AccessorResults["decode-or-range-failure"];
                        return {};
                    }
                    ++recognition_.AccessorInstructions;
                    if (instruction.bClobbersAll || instruction.Kind == InstructionKind::IfThen ||
                        instruction.bSwitchesMode || instruction.bBranchesOnTest)
                    {
                        ++recognition_.AccessorResults["clobber-it-mode-or-test-branch"];
                        return {};
                    }
                    if (instruction.bConditional)
                    {
                        if (instruction.Kind == InstructionKind::Branch ||
                            instruction.Kind == InstructionKind::ConditionalBranch || instruction.Kind == InstructionKind::Return ||
                            instruction.Kind == InstructionKind::Call)
                        {
                            ++recognition_.AccessorResults["conditional-control-flow"];
                            return {};
                        }
                        const int pc = decoder->ProgramCounter();
                        if ((pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc)) ||
                            instruction.Dest == decoder->LinkRegister() || instruction.Dest2 == decoder->LinkRegister())
                        {
                            ++recognition_.AccessorResults["conditional-pc-or-lr-write"];
                            return {};
                        }
                        if (instruction.Dest >= 0 && static_cast<size_t>(instruction.Dest) < values.size())
                            values[static_cast<size_t>(instruction.Dest)] = {};
                        if (instruction.Dest2 >= 0 && static_cast<size_t>(instruction.Dest2) < values.size())
                            values[static_cast<size_t>(instruction.Dest2)] = {};
                        if (instruction.bWritesBackBase && instruction.Base >= 0 &&
                            static_cast<size_t>(instruction.Base) < values.size())
                        {
                            ++recognition_.AccessorResults["conditional-writeback-invalidated"];
                            values[static_cast<size_t>(instruction.Base)] = {};
                        }
                        at += instruction.Length;
                        continue;
                    }
                    if (instruction.bWritesBackBase)
                    {
                        ++recognition_.AccessorResults["writeback-base"];
                        return {};
                    }
                    if (instruction.Kind == InstructionKind::Return && function.Mode == CodeMode::Arm64)
                    {
                        uint32_t encoding = 0;
                        std::memcpy(&encoding, bytes, sizeof(encoding));
                        if (encoding != 0xD65F03C0u)
                        {
                            ++recognition_.AccessorResults["noncanonical-arm64-return"];
                            return {};
                        }
                    }
                    if (instruction.Kind == InstructionKind::Return ||
                        (instruction.Kind == InstructionKind::Branch && instruction.Base == decoder->LinkRegister() &&
                         instruction.Value == 0 && instruction.AccessWidth == 0 && instruction.Dest < 0))
                    {
                        if (!values[0].Known() || values[0].PageBase || values[0].ArgumentShift != 0)
                        {
                            ++recognition_.AccessorResults["return-value-not-simple-pointer"];
                            return {};
                        }
                        summary->second = values[0];
                        ++recognition_.AccessorSummaries;
                        ++recognition_.AccessorResults["summary-produced"];
                        return summary->second;
                    }
                    if (instruction.bConditional || instruction.Kind == InstructionKind::Branch ||
                        instruction.Kind == InstructionKind::ConditionalBranch || instruction.Kind == InstructionKind::IfThen ||
                        instruction.bSwitchesMode || instruction.bBranchesOnTest || instruction.Kind == InstructionKind::Call)
                    {
                        ++recognition_.AccessorResults["control-flow-or-call"];
                        return {};
                    }
                    const int pc = decoder->ProgramCounter();
                    if ((pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc)) ||
                        instruction.Dest == decoder->LinkRegister() || instruction.Dest2 == decoder->LinkRegister())
                    {
                        ++recognition_.AccessorResults["pc-or-lr-write"];
                        return {};
                    }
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
                            {
                                ++recognition_.AccessorResults["literal-read-failure"];
                                return {};
                            }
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
                        {
                            ++recognition_.AccessorResults["unsupported-thumb32-move"];
                            return {};
                        }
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
                        ++recognition_.AccessorResults["unsupported-instruction-kind"];
                        return {};
                    }
                    if (instruction.Dest >= 0 && instruction.Dest < kMaxTrackedRegisters)
                        values[static_cast<size_t>(instruction.Dest)] = value;
                    if (instruction.Dest2 >= 0 && instruction.Dest2 < kMaxTrackedRegisters)
                        values[static_cast<size_t>(instruction.Dest2)] = {};
                    at += instruction.Length;
                }
                if (at < end)
                {
                    ++recognition_.AccessorLimitHits;
                    ++recognition_.AccessorResults["instruction-window-exhausted"];
                }
                else
                    ++recognition_.AccessorResults["fell-through-without-return"];
                return {};
            }

            void ScanEntryConsumer(uintptr_t target, uintptr_t site,
                                   const std::array<Role, kMaxTrackedRegisters> &arguments, size_t count)
            {
                if (!functionEntryTrusted_ || site < functionStart_ || site >= functionLimit_)
                    return;
                const bool hasEntryArgument = std::any_of(arguments.begin(), arguments.begin() + count,
                                                          [](const Role &role)
                                                          { return role.Kind == RoleKind::Entry && role.EntrySite != 0; });
                if (!hasEntryArgument)
                    return;
                ++recognition_.InterproceduralWitnessAttempts;
                std::string entryArguments;
                for (size_t index = 0; index < count; ++index)
                {
                    const Role &role = arguments[index];
                    if (role.Kind != RoleKind::Entry || role.EntrySite == 0)
                        continue;
                    if (!entryArguments.empty())
                        entryArguments += ",";
                    entryArguments += "r" + std::to_string(index) + "@" + Hex(role.EntrySite) +
                                      "{root=" + Hex(role.Global) + ",blocks_offset=" +
                                      std::to_string(role.BlocksOffset) + ",blocks_bit=" +
                                      std::to_string(role.BlocksBit) + ",stride=" +
                                      std::to_string(role.EntryStride) + "}";
                }
                const std::string callContext =
                    "caller=" + Hex(functionStart_) + " caller_mode=" + CodeModeName(functionMode_) +
                    " caller_bound=" + Hex(functionLimit_) + " caller_confidence=" +
                    CodeEvidenceConfidenceName(functionConfidence_) + " call_site=" + Hex(site) +
                    " call_target=" + Hex(target) + " entry_args=" + entryArguments;
                const auto addDiagnostic = [&](std::string detail, uint64_t score = 0)
                {
                    const std::string text = callContext + " " + std::move(detail);
                    if (interproceduralDiagnostics_.size() < kMaxInterproceduralDiagnosticSamples)
                    {
                        interproceduralDiagnostics_.emplace_back(score, text);
                        return;
                    }
                    const auto weakest = std::min_element(
                        interproceduralDiagnostics_.begin(), interproceduralDiagnostics_.end(),
                        [](const auto &left, const auto &right)
                        { return left.first < right.first; });
                    ++interproceduralDiagnosticsOmitted_;
                    if (weakest != interproceduralDiagnostics_.end() && score > weakest->first)
                        *weakest = {score, text};
                };
                if (recognition_.InterproceduralWitnessScans >= options_.MaxInterproceduralWitnesses)
                {
                    ++recognition_.InterproceduralWitnessLimitHits;
                    addDiagnostic("status=skipped reason=witness-limit");
                    return;
                }
                FunctionRange callee;
                if (!functions_.GetEntry(target, callee) || !callee.CanUseForContract() || callee.Start == functionStart_)
                {
                    addDiagnostic("status=skipped reason=callee-entry-untrusted-or-missing");
                    return;
                }
                const uint64_t calleeEnd = EntryCodeLimit(callee);
                const auto calleeDecoder = CreateInstructionDecoder(image_.Module().architecture, callee.Mode);
                if (!calleeDecoder || calleeDecoder->RegisterCount() <= 0 ||
                    calleeDecoder->RegisterCount() > kMaxTrackedRegisters || callee.Start > UINTPTR_MAX ||
                    calleeEnd <= callee.Start || callee.Start % calleeDecoder->Stride() != 0)
                {
                    addDiagnostic("status=skipped reason=callee-decoder-or-range-invalid callee=" + Hex(callee.Start) +
                                  " callee_mode=" + CodeModeName(callee.Mode) + " callee_bound=" + Hex(calleeEnd));
                    return;
                }

                ++recognition_.InterproceduralWitnessScans;
                std::vector<Role> savedRoles = std::move(roles_);
                const InstructionDecoder *savedDecoder = decoder_;
                const uint8_t savedPointerWidth = pointerWidth_;
                const uint8_t savedPointerShift = pointerShift_;
                const uint8_t savedItState = itState_;
                const int savedPendingLowRegister = pendingLowRegister_;
                const uint32_t savedPendingLowHalf = pendingLowHalf_;
                const uintptr_t savedFunctionStart = functionStart_;
                const uint64_t savedFunctionLimit = functionLimit_;
                const CodeMode savedFunctionMode = functionMode_;
                const CodeEvidenceConfidence savedFunctionConfidence = functionConfidence_;
                const bool savedFunctionEntryTrusted = functionEntryTrusted_;
                const bool savedLastCallSummarized = lastCallSummarized_;
                const bool savedInterproceduralScan = interproceduralScan_;
                const CodeCallWitnessContext savedCallWitness = callWitnessContext_;
                std::vector<NameStoreContract> savedContracts = std::move(contracts_);
                contracts_.clear();
                const FunctionProgress progressBefore = RawProgress();
                size_t decodedInstructions = 0;
                size_t processedInstructions = 0;
                size_t scheduledPaths = 1;
                size_t pathCount = 0;
                size_t branchEdges = 0;
                size_t callsFollowed = 0;
                size_t callsUnSummarized = 0;
                size_t pathLimitHits = 0;
                size_t pathStopCount = 0;
                bool scanIncomplete = false;
                bool loopIncomplete = false;
                std::string incompleteReason;
                std::vector<InterproceduralPathStop> pathStops;

                const auto stopPath = [&](const char *reason, uintptr_t stopSite,
                                          const Instruction *instruction, const uint8_t *bytes,
                                          uintptr_t branchTarget = 0)
                {
                    ++pathStopCount;
                    if (pathStops.size() >= 8)
                        return;
                    InterproceduralPathStop stop;
                    stop.Site = stopSite;
                    stop.Target = branchTarget;
                    stop.Reason = reason;
                    if (bytes && decoder_)
                    {
                        const size_t rawBytes = instruction
                                                    ? std::min<size_t>(instruction->Length, sizeof(stop.Raw))
                                                    : std::min<size_t>(decoder_->Stride(), sizeof(stop.Raw));
                        for (size_t index = 0; index < rawBytes; ++index)
                            stop.Raw |= static_cast<uint32_t>(bytes[index]) << (index * 8u);
                    }
                    pathStops.push_back(std::move(stop));
                };
                const auto failPath = [&](const char *reason, uintptr_t stopSite,
                                          const Instruction *instruction, const uint8_t *bytes)
                {
                    scanIncomplete = true;
                    if (incompleteReason.empty())
                        incompleteReason = reason;
                    stopPath(reason, stopSite, instruction, bytes);
                };

                const auto scan = [&]()
                {
                    decoder_ = calleeDecoder.get();
                    pointerWidth_ = image_.Module().pointerWidth;
                    pointerShift_ = pointerWidth_ == 4 ? 2 : 3;
                    itState_ = 0;
                    pendingLowRegister_ = -1;
                    pendingLowHalf_ = 0;
                    functionStart_ = static_cast<uintptr_t>(callee.Start);
                    functionLimit_ = calleeEnd;
                    functionMode_ = callee.Mode;
                    functionConfidence_ = callee.Confidence;
                    functionEntryTrusted_ = true;
                    interproceduralScan_ = true;
                    callWitnessContext_ = {true, savedFunctionStart, savedFunctionLimit, savedFunctionMode,
                                           savedFunctionConfidence, site, static_cast<uintptr_t>(callee.Start)};
                    roles_.assign(static_cast<size_t>(decoder_->RegisterCount()), Role{});
                    ResetRoles();
                    const size_t calleeArguments = std::min(decoder_->ArgumentRegisterCount(),
                                                            std::min(count, roles_.size()));
                    for (size_t index = 0; index < calleeArguments; ++index)
                        if (arguments[index].Kind == RoleKind::Entry)
                            Assign(static_cast<int>(index), arguments[index]);

                    CodeWindow window(image_.Memory(), 4096);
                    const size_t instructionLimit = std::min<size_t>(options_.MaxInterproceduralInstructions, 256);
                    std::vector<PendingCodePath> paths;
                    paths.push_back({static_cast<uintptr_t>(callee.Start), roles_, itState_, pendingLowRegister_, pendingLowHalf_, {}});
                    const auto enqueuePath = [&](uintptr_t branchTarget, const std::vector<Role> &pathRoles,
                                                 uint8_t pathItState, int pendingRegister, uint32_t pendingHalf,
                                                 const std::vector<uintptr_t> &visited, uintptr_t branchSite,
                                                 const Instruction &instruction, const uint8_t *bytes)
                    {
                        if (branchTarget < callee.Start || branchTarget >= calleeEnd)
                        {
                            failPath("branch-target-out-of-range", branchSite, &instruction, bytes);
                            return;
                        }
                        if (branchTarget % decoder_->Stride() != 0)
                        {
                            failPath("unaligned-branch-target", branchSite, &instruction, bytes);
                            return;
                        }
                        if (std::find(visited.begin(), visited.end(), branchTarget) != visited.end())
                        {
                            loopIncomplete = true;
                            if (incompleteReason.empty())
                                incompleteReason = "path-loop";
                            stopPath("loop-edge-bounded", branchSite, &instruction, bytes, branchTarget);
                            return;
                        }
                        if (scheduledPaths >= kMaxControlFlowPathsPerFunction)
                        {
                            ++pathLimitHits;
                            ++recognition_.InterproceduralWitnessLimitHits;
                            failPath("path-limit", branchSite, &instruction, bytes);
                            return;
                        }
                        ++scheduledPaths;
                        ++branchEdges;
                        paths.push_back({branchTarget, pathRoles, pathItState, pendingRegister, pendingHalf, visited});
                    };

                    while (!paths.empty() && !scanIncomplete)
                    {
                        PendingCodePath path = std::move(paths.back());
                        paths.pop_back();
                        roles_ = std::move(path.Roles);
                        itState_ = path.ItState;
                        pendingLowRegister_ = path.PendingLowRegister;
                        pendingLowHalf_ = path.PendingLowHalf;
                        ++pathCount;
                        uintptr_t address = path.Start;
                        while (address < calleeEnd)
                        {
                            if (decodedInstructions >= instructionLimit)
                            {
                                ++recognition_.InterproceduralWitnessLimitHits;
                                failPath("instruction-limit", address, nullptr, nullptr);
                                break;
                            }
                            const size_t available = static_cast<size_t>(
                                std::min<uint64_t>(decoder_->MaxInstructionBytes(), calleeEnd - address));
                            const uint8_t *bytes = window.At(address, available);
                            if (available < decoder_->Stride() || !bytes)
                            {
                                failPath("read-truncated", address, nullptr, bytes);
                                break;
                            }
                            Instruction instruction;
                            if (!decoder_->Decode(bytes, available, address, instruction) ||
                                instruction.Length < decoder_->Stride() || instruction.Length > available ||
                                instruction.Length % decoder_->Stride() != 0)
                            {
                                failPath("decode-failed", address, nullptr, bytes);
                                break;
                            }
                            ++decodedInstructions;
                            path.VisitedAddresses.push_back(address);
                            if (instruction.bClobbersAll)
                            {
                                failPath("unknown-clobber", address, &instruction, bytes);
                                break;
                            }
                            const bool itControlled = itState_ != 0;
                            if (instruction.Kind == InstructionKind::Return)
                            {
                                if (itControlled)
                                {
                                    failPath("it-controlled-return", address, &instruction, bytes);
                                    break;
                                }
                                if (instruction.bConditional)
                                {
                                    const uintptr_t fallthrough = address + instruction.Length;
                                    if (fallthrough < calleeEnd)
                                        enqueuePath(fallthrough, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                                    path.VisitedAddresses, address, instruction, bytes);
                                    else
                                        stopPath("return-fallthrough-bound", address, &instruction, bytes);
                                }
                                stopPath(instruction.bConditional ? "conditional-return" : "return",
                                         address, &instruction, bytes);
                                break;
                            }
                            const bool branch = instruction.Kind == InstructionKind::Branch ||
                                                instruction.Kind == InstructionKind::ConditionalBranch;
                            if (branch)
                            {
                                if (itControlled)
                                {
                                    failPath("it-controlled-branch", address, &instruction, bytes);
                                    break;
                                }
                                const bool conditional = instruction.bConditional ||
                                                         instruction.Kind == InstructionKind::ConditionalBranch;
                                if (instruction.bSwitchesMode || instruction.Value == 0 ||
                                    instruction.Value > UINTPTR_MAX)
                                {
                                    failPath("indirect-or-mode-switch-branch", address, &instruction, bytes);
                                    break;
                                }
                                const uintptr_t fallthrough = address + instruction.Length;
                                const uintptr_t branchTarget = static_cast<uintptr_t>(instruction.Value);
                                enqueuePath(branchTarget, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                            path.VisitedAddresses, address, instruction, bytes);
                                if (conditional)
                                    enqueuePath(fallthrough, roles_, itState_, pendingLowRegister_, pendingLowHalf_,
                                                path.VisitedAddresses, address, instruction, bytes);
                                stopPath(conditional ? "conditional-branch" : "direct-branch", address,
                                         &instruction, bytes, branchTarget);
                                break;
                            }
                            const int pc = decoder_->ProgramCounter();
                            if (pc >= 0 && (instruction.Dest == pc || instruction.Dest2 == pc))
                            {
                                failPath("pc-write", address, &instruction, bytes);
                                break;
                            }
                            if ((instruction.bBranchesOnTest && instruction.Kind != InstructionKind::Call) ||
                                (instruction.bSwitchesMode && instruction.Kind != InstructionKind::Call))
                            {
                                failPath(instruction.bBranchesOnTest ? "branch-on-test" : "mode-switch",
                                         address, &instruction, bytes);
                                break;
                            }
                            if (instruction.Kind == InstructionKind::Call &&
                                (instruction.bConditional || itState_ != 0))
                            {
                                failPath("conditional-call", address, &instruction, bytes);
                                break;
                            }
                            if (instruction.Kind == InstructionKind::Call)
                            {
                                ++callsFollowed;
                                lastCallSummarized_ = false;
                            }
                            else
                                lastCallSummarized_ = false;
                            Process(instruction, address);
                            ++processedInstructions;
                            if (instruction.Kind == InstructionKind::Call && !lastCallSummarized_)
                            {
                                ++callsUnSummarized;
                                ClearCallerSaved();
                            }
                            address += instruction.Length;
                            if (address >= calleeEnd)
                                stopPath("callee-bound", address, nullptr, nullptr);
                        }
                    }
                    if (loopIncomplete)
                        scanIncomplete = true;
                };
                scan();
                AccumulateInterproceduralProgress(progressBefore);
                recognition_.InterproceduralWitnessInstructions += processedInstructions;
                recognition_.InterproceduralWitnessPaths += pathCount;
                recognition_.InterproceduralWitnessBranchEdges += branchEdges;
                recognition_.InterproceduralWitnessCallsSeen += callsFollowed;
                recognition_.InterproceduralWitnessCallsUnSummarized += callsUnSummarized;
                if (scanIncomplete)
                    ++recognition_.InterproceduralWitnessIncompleteScans;

                roles_ = std::move(savedRoles);
                decoder_ = savedDecoder;
                pointerWidth_ = savedPointerWidth;
                pointerShift_ = savedPointerShift;
                itState_ = savedItState;
                pendingLowRegister_ = savedPendingLowRegister;
                pendingLowHalf_ = savedPendingLowHalf;
                functionStart_ = savedFunctionStart;
                functionLimit_ = savedFunctionLimit;
                functionMode_ = savedFunctionMode;
                functionConfidence_ = savedFunctionConfidence;
                functionEntryTrusted_ = savedFunctionEntryTrusted;
                lastCallSummarized_ = savedLastCallSummarized;
                interproceduralScan_ = savedInterproceduralScan;
                callWitnessContext_ = savedCallWitness;
                std::vector<NameStoreContract> consumerContracts = std::move(contracts_);
                contracts_ = std::move(savedContracts);
                std::vector<std::string> headerSites;
                std::vector<std::string> widthTests;
                std::vector<std::string> contractShapes;
                size_t completeContracts = 0;
                const auto appendUnique = [](std::vector<std::string> &values, std::string value)
                {
                    if (std::find(values.begin(), values.end(), value) == values.end() && values.size() < 8)
                        values.push_back(std::move(value));
                };
                const auto join = [](const std::vector<std::string> &values)
                {
                    std::string result;
                    for (const std::string &value : values)
                    {
                        if (!result.empty())
                            result += ",";
                        result += value;
                    }
                    return result;
                };
                for (const NameStoreContract &consumer : consumerContracts)
                {
                    completeContracts += consumer.Complete();
                    for (const EvidenceStep &step : consumer.Evidence)
                    {
                        if (step.Kind == EvidenceKind::HeaderLoad)
                            appendUnique(headerSites, Hex(step.Site) + ":offset=" + std::to_string(step.Value));
                        else if (step.Kind == EvidenceKind::WidthTest)
                            appendUnique(widthTests, Hex(step.Site) + ":mask=" + Hex(step.Value));
                    }
                    appendUnique(contractShapes,
                                 "root=" + Hex(consumer.Root) + ",blocks_offset=" +
                                     std::to_string(consumer.NamePool.BlocksOffset) + ",blocks_bit=" +
                                     std::to_string(consumer.NamePool.BlocksBit) + ",stride=" +
                                     std::to_string(consumer.NamePool.EntryStride) + ",header_offset=" +
                                     std::to_string(consumer.NamePool.HeaderOffset) + ",length_shift=" +
                                     std::to_string(consumer.NamePool.LengthShift) + ",wide_mask=" +
                                     Hex(consumer.NamePool.WideMask));
                }
                recognition_.InterproceduralWitnessCompleteContracts += completeContracts;
                std::string stops;
                for (const InterproceduralPathStop &stop : pathStops)
                {
                    if (!stops.empty())
                        stops += ",";
                    stops += stop.Reason + "@" + Hex(stop.Site) + ":raw=" + Hex(stop.Raw);
                    if (stop.Target != 0)
                        stops += ":target=" + Hex(stop.Target);
                }
                const uint64_t diagnosticScore = static_cast<uint64_t>(completeContracts) * 1000000000000000ull +
                                                 static_cast<uint64_t>(widthTests.size()) * 1000000000000ull +
                                                 static_cast<uint64_t>(headerSites.size()) * 1000000000ull +
                                                 static_cast<uint64_t>(processedInstructions);
                addDiagnostic("status=" + std::string(scanIncomplete ? "incomplete" : "complete") +
                                  " callee=" + Hex(callee.Start) + " callee_mode=" + CodeModeName(callee.Mode) +
                                  " callee_bound=" + Hex(calleeEnd) + " callee_confidence=" +
                                  CodeEvidenceConfidenceName(callee.Confidence) + " decoded=" +
                                  std::to_string(decodedInstructions) + " processed=" +
                                  std::to_string(processedInstructions) + " paths=" + std::to_string(pathCount) +
                                  " branch_edges=" + std::to_string(branchEdges) + " path_limit_hits=" +
                                  std::to_string(pathLimitHits) + " calls_seen=" + std::to_string(callsFollowed) +
                                  " path_stops=" + std::to_string(pathStopCount) + " stop_samples=" +
                                  std::to_string(pathStops.size()) +
                                  " calls_unsummarized=" + std::to_string(callsUnSummarized) +
                                  " stop_reason=" + (incompleteReason.empty() ? std::string("none") : incompleteReason) +
                                  " stops=" + (stops.empty() ? std::string("none") : stops) +
                                  " header_sites=" + (headerSites.empty() ? std::string("none") : join(headerSites)) +
                                  " width_tests=" + (widthTests.empty() ? std::string("none") : join(widthTests)) +
                                  " contracts=" + std::to_string(consumerContracts.size()) + " complete_contracts=" +
                                  std::to_string(completeContracts) + " shapes=" +
                                  (contractShapes.empty() ? std::string("none") : join(contractShapes)),
                              diagnosticScore);
                for (NameStoreContract &consumer : consumerContracts)
                {
                    if (scanIncomplete && !consumer.Complete())
                        continue;
                    auto existing = std::find_if(contracts_.begin(), contracts_.end(),
                                                 [&](const NameStoreContract &candidate)
                                                 { return SameChain(candidate, consumer); });
                    if (existing != contracts_.end())
                    {
                        if (consumer.Complete() && !existing->Complete())
                            *existing = std::move(consumer);
                        continue;
                    }
                    if (contracts_.size() < options_.MaxContracts)
                    {
                        contracts_.push_back(std::move(consumer));
                        continue;
                    }
                    ++recognition_.ContractLimitHits;
                    if (consumer.Complete())
                    {
                        const auto incomplete = std::find_if(contracts_.begin(), contracts_.end(),
                                                             [](const NameStoreContract &candidate)
                                                             { return !candidate.Complete(); });
                        if (incomplete != contracts_.end())
                            *incomplete = std::move(consumer);
                    }
                }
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
                if (direct && !interproceduralScan_)
                    ScanEntryConsumer(static_cast<uintptr_t>(instruction.Value), site, arguments, count);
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
                if (callWitnessContext_.Active)
                {
                    contract.Evidence.push_back({EvidenceKind::FunctionEntryWitness,
                                                 callWitnessContext_.CallerEntry,
                                                 static_cast<uint64_t>(callWitnessContext_.CallerConfidence)});
                    contract.Evidence.push_back({EvidenceKind::CodeModeWitness,
                                                 callWitnessContext_.CallerEntry,
                                                 static_cast<uint64_t>(callWitnessContext_.CallerMode)});
                    contract.Evidence.push_back({EvidenceKind::CodeScanBoundWitness,
                                                 callWitnessContext_.CallerEntry,
                                                 callWitnessContext_.CallerBound});
                    contract.Evidence.push_back({EvidenceKind::CallArgument, callWitnessContext_.CallSite,
                                                 role.EntrySite});
                    contract.Evidence.push_back({EvidenceKind::DirectCallWitness, callWitnessContext_.CallSite,
                                                 callWitnessContext_.CalleeEntry});
                }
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
                    contract.Evidence.push_back({EvidenceKind::UnresolvedRoot,
                                                 callWitnessContext_.Active ? callWitnessContext_.CallerEntry : functionStart_, 0});
                contract.Evidence.push_back({EvidenceKind::Shift, role.ShiftSite, static_cast<uint64_t>(role.BlocksBit)});
                contract.Evidence.push_back({EvidenceKind::ScaleAdd, role.BlockSlotSite, pointerWidth_});
                contract.Evidence.push_back({EvidenceKind::TableLoad, role.TableLoadSite, static_cast<uint64_t>(role.BlocksOffset)});
                contract.Evidence.push_back({EvidenceKind::Mask, role.EntryIndexSite, role.IdMask});
                contract.Evidence.push_back({EvidenceKind::EntryLoad, role.EntrySite, static_cast<uint64_t>(role.EntryStride)});
                contract.Evidence.push_back({EvidenceKind::HeaderLoad, role.HeaderSite, static_cast<uint64_t>(role.HeaderOffset)});
                if (role.LengthShift > 0)
                {
                    contract.Evidence.push_back({EvidenceKind::Shift, role.LengthSite, static_cast<uint64_t>(role.LengthShift)});
                    contract.Evidence.push_back(
                        {EvidenceKind::HeaderLengthShiftWitness, role.LengthSite, role.HeaderSite});
                }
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
                    contract.Evidence.push_back({EvidenceKind::UnresolvedRoot,
                                                 callWitnessContext_.Active ? callWitnessContext_.CallerEntry : functionStart_, 0});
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

                if (IsFlowRole(base.Kind) || IsFlowRole(source.Kind))
                {
                    const char *shiftBucket = shift == 0 ? "0" : shift <= 3 ? "1-3"
                                                                            : "4+";
                    const std::string pair = std::string(RoleName(base.Kind)) + "+" + RoleName(source.Kind) +
                                             ":s" + shiftBucket + ":scale" + std::to_string(scalesIndex) +
                                             ":swap" + std::to_string(allowSwap);
                    ++recognition_.RoleCombinations[pair];
                }

                const unsigned blockIndexShift = source.Kind == RoleKind::BlockIndex
                                                     ? static_cast<unsigned>(source.AddressShift) + shift
                                                     : shift;
                const unsigned indexShift = source.Kind == RoleKind::BlockIndex
                                                ? blockIndexShift
                                                : static_cast<unsigned>(source.Shift) + shift;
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
                    ++recognition_.RoleCombineRejections["block-pointer-array-origin-mismatch"];
                    return InputRole();
                }
                if (base.Kind == RoleKind::BlockPointer && source.Kind == RoleKind::EntryIndex)
                {
                    ++recognition_.EntryCombineCandidates;
                    if (!scalesIndex)
                        ++recognition_.RoleCombineRejections["entry-index-scale-not-enabled"];
                    else if (indexShift < 1 || indexShift > 3)
                    {
                        ++recognition_.EntryCombineShiftRejected;
                        ++recognition_.RoleCombineRejections["entry-index-shift-outside-1-3"];
                    }
                    if (base.BlocksBit > 0 && source.BlocksBit > 0 && base.BlocksBit != source.BlocksBit)
                    {
                        ++recognition_.EntryCombineBlockBitsRejected;
                        ++recognition_.RoleCombineRejections["entry-index-block-bits-mismatch"];
                    }
                    if (!SameIndexOrigin(base, source))
                    {
                        ++recognition_.EntryCombineOriginMismatch;
                        ++recognition_.RoleCombineRejections["entry-index-origin-mismatch"];
                    }
                    if (source.IdMask == 0 || !std::has_single_bit(source.IdMask + 1))
                    {
                        ++recognition_.EntryCombineMaskInvalid;
                        ++recognition_.RoleCombineRejections["entry-index-mask-not-contiguous-low-bits"];
                    }
                }
                if (base.Kind == RoleKind::BlockPointer && source.Kind == RoleKind::ArrayWithin)
                {
                    if (!scalesIndex)
                        ++recognition_.RoleCombineRejections["array-entry-scale-not-enabled"];
                    else if (indexShift < 2 || indexShift > 3)
                        ++recognition_.RoleCombineRejections["array-entry-shift-outside-2-3"];
                }
                if (base.Kind == RoleKind::BlockPointer && source.Kind != RoleKind::EntryIndex &&
                    source.Kind != RoleKind::ArrayWithin)
                {
                    ++recognition_.UnindexedBlockPointerCombinations;
                    ++recognition_.RoleCombineRejections["block-pointer-without-entry-index"];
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
                        ++recognition_.RoleCombineRejections["array-entry-block-bits-mismatch"];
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
                if (base.Kind == RoleKind::Global)
                {
                    ++recognition_.GlobalBaseLoadAttempts;
                    if (instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                        ++recognition_.GlobalBasePointerLoads;
                    else
                        ++recognition_.GlobalBaseOtherLoads;
                }
                else if (IsFlowRole(base.Kind))
                    ++recognition_.LoadBaseRoles[std::string(RoleName(base.Kind)) + ":width" +
                                                 std::to_string(instruction.AccessWidth) +
                                                 ":sign" + std::to_string(instruction.bSignExtends)];
                if (base.Kind == RoleKind::BlockSlot)
                {
                    ++recognition_.BlockSlotLoadAttempts;
                    if (instruction.AccessWidth != pointerWidth_)
                        ++recognition_.BlockSlotLoadResults["wrong-width"];
                    else if (instruction.bSignExtends)
                        ++recognition_.BlockSlotLoadResults["sign-extended"];
                    else
                        ++recognition_.BlockSlotLoadResults["pointer-load"];
                }
                if (base.Kind == RoleKind::Entry)
                {
                    ++recognition_.EntryLoadAttempts;
                    if (instruction.AccessWidth == 2 && !instruction.bSignExtends)
                        ++recognition_.EntryLoadResults["header-width-load"];
                    else if (instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                        ++recognition_.EntryLoadResults["pointer-width-load"];
                    else
                        ++recognition_.EntryLoadResults["other-width-or-sign-extended"];
                }
                if (base.Kind == RoleKind::BlockSlot && instruction.AccessWidth == pointerWidth_ && !instruction.bSignExtends)
                {
                    ++recognition_.BlockPointerLoads;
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
                    // 条件写入不能产生确定值，写回与加载目标重叠时也不消费本次加载证据
                    if (conditional &&
                        (IsTrackedRole(CopyRole(instruction.Dest).Kind) ||
                         IsTrackedRole(CopyRole(instruction.Dest2).Kind) ||
                         (instruction.bWritesBackBase && IsTrackedRole(CopyRole(instruction.Base).Kind))))
                        ++recognition_.ConditionalChainWritesInvalidated;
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
                        UpdateEntryHeaderAliases(header);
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
                case InstructionKind::AndRegister:
                {
                    const Role left = CopyRole(instruction.Base);
                    const Role right = CopyRole(instruction.Source);
                    const auto makeEntryIndex = [&](const Role &mask, const Role &index)
                    {
                        Role role = InputRole();
                        if (!mask.ScalarKnown || index.Kind != RoleKind::Input || index.InputId == 0 ||
                            instruction.ShiftType != ShiftKind::Lsl || instruction.Shift > 3 ||
                            instruction.OperandWidth != pointerWidth_ || index.InputWidth != pointerWidth_)
                            return role;
                        const uint64_t shiftMask = instruction.Shift == 0
                                                       ? 0
                                                       : (uint64_t{1} << instruction.Shift) - 1;
                        if ((mask.Scalar & shiftMask) != 0)
                            return role;
                        const uint64_t idMask = mask.Scalar >> instruction.Shift;
                        if (idMask == 0 || !std::has_single_bit(idMask + 1))
                            return role;
                        const unsigned blockBits = std::bit_width(idMask);
                        if (blockBits < 8 || blockBits > 24)
                            return role;
                        role.Kind = RoleKind::EntryIndex;
                        role.InputId = index.InputId;
                        SetIndexWidth(role, index, instruction.OperandWidth);
                        role.BlocksBit = static_cast<int32_t>(blockBits);
                        role.IdMask = idMask;
                        role.Shift = instruction.Shift;
                        role.EntryStride = instruction.Shift == 0
                                               ? 0
                                               : static_cast<int32_t>(uint32_t{1} << instruction.Shift);
                        role.EntryIndexSite = site;
                        return role;
                    };
                    Role role = makeEntryIndex(left, right);
                    if (role.Kind == RoleKind::Input && instruction.Shift == 0)
                        role = makeEntryIndex(right, left);
                    Assign(instruction.Dest, role);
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
            std::vector<TraceStep> traceSteps_;
            std::array<TraceStep, kMaxPrefaceSteps> preTraceSteps_{};
            size_t preTraceCount_ = 0;
            size_t preTraceWrite_ = 0;
            std::map<std::string, size_t> stopSamplesPerReason_;
            std::vector<std::pair<uint64_t, std::string>> interproceduralDiagnostics_;
            uint64_t interproceduralDiagnosticsOmitted_ = 0;
            FunctionProgress interproceduralProgress_;
            FunctionProgress traceProgressAtStart_{};
            uint64_t traceStage_ = 0;
            uintptr_t traceStopSite_ = 0;
            bool traceActive_ = false;
            std::string traceStopReason_ = "entry-bound";
            uintptr_t functionStart_ = 0;
            uint64_t functionLimit_ = 0;
            bool functionEntryTrusted_ = false;
            bool lastCallSummarized_ = false;
            bool interproceduralScan_ = false;
            CodeCallWitnessContext callWitnessContext_;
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
