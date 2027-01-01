#include "nextdumper/analysis/CodeRanges.hpp"

#include <algorithm>
#include <array>
#include <set>
#include <tuple>
#include <utility>

#include "ElfCodeEvidence.hpp"

namespace nextdumper::analysis
{
    namespace
    {
        struct ExecutableRange
        {
            uint64_t Start = 0, End = 0;
        };

        struct ModeSpan
        {
            uint64_t Start = 0, End = 0;
            CodeMode Mode = CodeMode::Unknown;
            CodeEvidenceConfidence Confidence = CodeEvidenceConfidence::Unknown;
            std::string Source;
            unsigned Priority = 0;
            bool Precise = false;
            bool Conflicted = false;
        };

        struct StrictPrologue
        {
            CodeMode Mode = CodeMode::Unknown;
            size_t Bytes = 0;
            const char *Source = "strict-prologue-unavailable";
            bool Ambiguous = false;
        };

        std::vector<ExecutableRange> ExecutableRanges(const module::ModuleImage &module)
        {
            std::vector<ExecutableRange> ranges;
            for (const auto &segment : module.segments)
                if (segment.executable && segment.readable && segment.end > segment.start)
                    ranges.push_back({segment.start, segment.end});
            std::sort(ranges.begin(), ranges.end(), [](const auto &a, const auto &b)
                      { return a.Start < b.Start; });
            std::vector<ExecutableRange> merged;
            for (const auto &range : ranges)
            {
                if (!merged.empty() && range.Start < merged.back().End)
                    merged.back().End = std::max(merged.back().End, range.End);
                else
                    merged.push_back(range);
            }
            return merged;
        }

        uint64_t ExecutableLimit(const std::vector<ExecutableRange> &ranges, uint64_t address)
        {
            const auto at = std::upper_bound(ranges.begin(), ranges.end(), address,
                                             [](uint64_t value, const auto &range)
                                             { return value < range.Start; });
            if (at == ranges.begin())
                return 0;
            const auto &range = *std::prev(at);
            return address < range.End ? range.End : 0;
        }

        void AddSpan(std::vector<ModeSpan> &spans, const std::vector<ExecutableRange> &executable,
                     uint64_t start, uint64_t end, CodeMode mode, CodeEvidenceConfidence confidence,
                     const std::string &source, unsigned priority, bool precise = false, bool conflicted = false)
        {
            if (end <= start)
                return;
            auto at = std::lower_bound(executable.begin(), executable.end(), start,
                                       [](const auto &range, uint64_t value)
                                       { return range.End <= value; });
            for (; at != executable.end() && at->Start < end; ++at)
            {
                const uint64_t low = std::max(start, at->Start), high = std::min(end, at->End);
                if (high > low)
                    spans.push_back({low, high, mode, confidence, source, priority,
                                     precise && low == start && high == end, conflicted});
            }
        }

        bool SameRangeEvidence(const CodeRange &left, const CodeRange &right)
        {
            return left.Mode == right.Mode && left.Source == right.Source && left.Precise == right.Precise &&
                   left.ModeConfidence == right.ModeConfidence && left.ModeSource == right.ModeSource &&
                   left.Conflicted == right.Conflicted;
        }

        // mapping 是字节模式证据，函数 size 只提供推断覆盖，不能覆盖 $d 或入口处的硬冲突
        std::vector<CodeRange> ResolveRanges(const std::vector<ModeSpan> &spans)
        {
            struct Event
            {
                uint64_t Address;
                size_t Span;
                bool Add;
            };
            std::vector<Event> events;
            events.reserve(spans.size() * 2);
            for (size_t index = 0; index < spans.size(); ++index)
            {
                events.push_back({spans[index].Start, index, true});
                events.push_back({spans[index].End, index, false});
            }
            std::sort(events.begin(), events.end(), [](const auto &a, const auto &b)
                      { return std::tie(a.Address, a.Add, a.Span) < std::tie(b.Address, b.Add, b.Span); });
            std::array<std::set<std::pair<CodeEvidenceConfidence, size_t>>, 4> active;
            std::array<std::array<size_t, 5>, 4> counts{};
            std::array<size_t, 4> conflicts{};
            const auto distinct = [&](unsigned priority)
            {
                return std::count_if(counts[priority].begin(), counts[priority].end(),
                                     [](size_t count)
                                     { return count != 0; });
            };
            const auto representative = [&](unsigned priority) -> const ModeSpan &
            { return spans[active[priority].rbegin()->second]; };
            std::vector<CodeRange> ranges;
            for (size_t index = 0; index < events.size();)
            {
                const uint64_t start = events[index].Address;
                do
                {
                    const auto &event = events[index];
                    const auto &span = spans[event.Span];
                    auto &bucket = active[span.Priority];
                    auto &count = counts[span.Priority][static_cast<size_t>(span.Mode)];
                    if (event.Add)
                    {
                        bucket.insert({span.Confidence, event.Span});
                        ++count;
                        conflicts[span.Priority] += span.Conflicted;
                    }
                    else
                    {
                        bucket.erase({span.Confidence, event.Span});
                        --count;
                        conflicts[span.Priority] -= span.Conflicted;
                    }
                    ++index;
                } while (index < events.size() && events[index].Address == start);
                if (index == events.size() || active[0].empty())
                    continue;
                const uint64_t end = events[index].Address;
                unsigned priority = !active[3].empty() ? 3 : !active[2].empty() ? 2
                                                         : !active[1].empty()   ? 1
                                                                                : 0;
                const ModeSpan &chosen = representative(priority);
                bool conflicted = conflicts[priority] != 0 || distinct(priority) > 1;
                // 入口 ABI 模式与 mapping 不一致时不能按优先级择一
                if (priority == 3 && !active[2].empty())
                    conflicted = conflicted || conflicts[2] != 0 || distinct(2) > 1 ||
                                 representative(2).Mode != chosen.Mode;
                CodeRange range;
                range.Start = start;
                range.End = end;
                range.Mode = conflicted ? CodeMode::Unknown : chosen.Mode;
                range.Source = conflicted ? "mapped-elf-conflict" : chosen.Source;
                range.ModeConfidence = conflicted ? CodeEvidenceConfidence::Unknown : chosen.Confidence;
                range.ModeSource = conflicted ? "mode-conflict" : chosen.Source;
                range.Precise = !conflicted && chosen.Precise;
                range.Conflicted = conflicted;
                if (!ranges.empty() && ranges.back().End == range.Start && SameRangeEvidence(ranges.back(), range))
                    ranges.back().End = range.End;
                else
                    ranges.push_back(std::move(range));
            }
            return ranges;
        }

        const CodeRange *RangeAt(const std::vector<CodeRange> &ranges, uint64_t address)
        {
            const auto at = std::upper_bound(ranges.begin(), ranges.end(), address,
                                             [](uint64_t value, const CodeRange &range)
                                             { return value < range.Start; });
            if (at == ranges.begin())
                return nullptr;
            const CodeRange &range = *std::prev(at);
            return address < range.End ? &range : nullptr;
        }

        StrictPrologue ProbeStrictPrologue(const MemoryView &memory, uint64_t start, uint64_t end,
                                           CodeEvidenceStats &stats, detail::MappedElfCodeEvidence &metadata)
        {
            StrictPrologue result;
            if (end <= start || end - start < 2 || start > UINTPTR_MAX)
                return result;
            const size_t size = static_cast<size_t>(std::min<uint64_t>(4, end - start));
            if (size > stats.PrologueByteBudget - stats.PrologueBytesRead)
            {
                metadata.Budget("entry-prologue-byte-budget-exhausted");
                return result;
            }
            ++stats.PrologueCandidates;
            stats.PrologueBytesRead += size;
            std::array<uint8_t, 4> bytes{};
            if (!memory.IsReadable(static_cast<uintptr_t>(start), size) ||
                !memory.ReadBytes(static_cast<uintptr_t>(start), bytes.data(), size).Ok())
            {
                ++stats.ReadFailures;
                metadata.Note("entry-prologue-unreadable", true);
                return result;
            }
            const uint16_t first = detail::U16(bytes.data());
            bool armPush = false;
            bool thumbPush16 = false;
            bool thumbPush32 = false;
            if (size == 4 && start % 4 == 0)
            {
                const uint32_t word = detail::U32(bytes.data());
                const uint16_t registers = static_cast<uint16_t>(word);
                armPush = (word & 0xFFFF0000u) == 0xE92D0000u &&
                          (registers & 0x4000u) && !(registers & 0xA000u);
            }
            if (start % 2 == 0 && (first & 0xFF00u) == 0xB500u)
                thumbPush16 = true;
            if (size == 4 && start % 2 == 0 && first == 0xE92Du)
            {
                const uint16_t registers = detail::U16(bytes.data() + 2);
                if ((registers & 0x4000u) && !(registers & 0xA000u) && (registers & 0x1FFFu))
                    thumbPush32 = true;
            }
            if (armPush && thumbPush32)
            {
                ++stats.ModeProbeAmbiguities;
                metadata.Note("arm32-prologue-bytes-match-arm-and-thumb-push");
                result.Source = "strict-prologue-isa-ambiguous";
                result.Ambiguous = true;
                return result;
            }
            if (armPush)
                return {CodeMode::Arm32, 4, "strict-arm-push-lr"};
            if (thumbPush16)
                return {CodeMode::Thumb, 2, "strict-thumb-push-lr"};
            if (thumbPush32)
                return {CodeMode::Thumb, 4, "strict-thumb32-push-lr"};
            return result;
        }

        void AddMappingSpans(detail::MappedElfCodeEvidence &metadata, const std::vector<ExecutableRange> &executable,
                             std::vector<ModeSpan> &spans)
        {
            auto &mappings = metadata.Mappings;
            std::sort(mappings.begin(), mappings.end(), [](const auto &a, const auto &b)
                      { return std::tie(a.Section, a.Source, a.Table, a.Start, a.Mode) <
                               std::tie(b.Section, b.Source, b.Table, b.Start, b.Mode); });
            for (size_t index = 0; index < mappings.size();)
            {
                const auto &first = mappings[index];
                size_t next = index + 1;
                bool conflicted = false;
                while (next < mappings.size() && mappings[next].Section == first.Section &&
                       mappings[next].Source == first.Source && mappings[next].Table == first.Table &&
                       mappings[next].Start == first.Start)
                {
                    conflicted = conflicted || mappings[next].Mode != first.Mode;
                    ++next;
                }
                uint64_t sectionStart = 0, sectionEnd = 0;
                if (metadata.SectionBounds(first.Section, sectionStart, sectionEnd))
                {
                    const uint64_t end = next < mappings.size() && mappings[next].Section == first.Section &&
                                                 mappings[next].Source == first.Source && mappings[next].Table == first.Table
                                             ? mappings[next].Start
                                             : sectionEnd;
                    const std::string source = first.Source + "-mapping-" + CodeModeName(first.Mode);
                    AddSpan(spans, executable, first.Start, end, first.Mode, CodeEvidenceConfidence::Authoritative,
                            source, 3, true, conflicted);
                }
                index = next;
            }
        }

        void AddFunctionEntries(detail::MappedElfCodeEvidence &metadata, const std::vector<ExecutableRange> &executable,
                                std::vector<ModeSpan> &spans, CodeRangeSet &set)
        {
            auto &functions = metadata.Functions;
            std::sort(functions.begin(), functions.end(), [](const auto &a, const auto &b)
                      { return std::tie(a.Start, a.Mode, a.Size, a.Source, a.Section) <
                               std::tie(b.Start, b.Mode, b.Size, b.Source, b.Section); });
            functions.erase(std::unique(functions.begin(), functions.end(), [](const auto &a, const auto &b)
                                        { return a.Start == b.Start && a.Mode == b.Mode && a.Size == b.Size &&
                                                 a.Source == b.Source && a.Section == b.Section; }),
                            functions.end());
            for (const auto &function : functions)
            {
                uint64_t limit = ExecutableLimit(executable, function.Start);
                if (!limit)
                    continue;
                uint64_t sectionStart = 0, sectionEnd = 0;
                if (metadata.SectionBounds(function.Section, sectionStart, sectionEnd))
                    limit = std::min(limit, sectionEnd);
                const uint64_t stride = function.Mode == CodeMode::Thumb ? 2 : 4;
                const bool sizeValid = function.Size >= stride && function.Size <= limit - function.Start;
                if (function.Size && !sizeValid)
                    metadata.Note("function-symbol-extent-invalid-or-outside-executable-section", true);
                CodeEntryEvidence entry;
                entry.Start = function.Start;
                entry.End = sizeValid ? function.Start + function.Size : limit;
                entry.Mode = function.Mode;
                entry.Source = function.Source + "-func";
                entry.Confidence = CodeEvidenceConfidence::Authoritative;
                entry.ExtentPrecise = sizeValid;
                set.Entries.push_back(entry);
                if (function.Mode == CodeMode::Arm64)
                    continue;
                if (sizeValid)
                    AddSpan(spans, executable, function.Start, entry.End, function.Mode, CodeEvidenceConfidence::Inferred,
                            function.Source + "-func-extent", 1);
                AddSpan(spans, executable, function.Start, std::min(limit, function.Start + stride), function.Mode,
                        CodeEvidenceConfidence::Authoritative, function.Source + "-func-entry-abi", 2);
            }
        }

        void AddExidxEntries(const MemoryView &memory, detail::MappedElfCodeEvidence &metadata,
                             const std::vector<ExecutableRange> &executable, const std::vector<CodeRange> &baseRanges,
                             std::vector<ModeSpan> &spans, CodeRangeSet &set)
        {
            auto &exidx = metadata.Exidx;
            std::sort(exidx.begin(), exidx.end(), [](const auto &a, const auto &b)
                      { return a.Start < b.Start; });
            std::vector<detail::ElfExidx> boundaries;
            for (const auto &boundary : exidx)
            {
                if (!boundaries.empty() && boundaries.back().Start == boundary.Start)
                {
                    auto &previous = boundaries.back();
                    previous.ThumbConflict = previous.ThumbConflict || boundary.ThumbConflict ||
                                             previous.Thumb != boundary.Thumb;
                    previous.CantUnwind = previous.CantUnwind || boundary.CantUnwind;
                    previous.DescriptorValid = previous.DescriptorValid && boundary.DescriptorValid;
                }
                else
                    boundaries.push_back(boundary);
            }
            for (size_t index = 0; index < boundaries.size(); ++index)
            {
                const auto &boundary = boundaries[index];
                const uint64_t execEnd = ExecutableLimit(executable, boundary.Start);
                if (!execEnd)
                {
                    metadata.Note("arm-exidx-boundary-not-in-readable-executable-segment");
                    continue;
                }
                const bool trailingCantUnwind = boundary.CantUnwind && index + 1 == boundaries.size();
                ++set.Stats.ExidxCandidates;
                const uint64_t unwindEnd = index + 1 < boundaries.size()
                                               ? std::min(execEnd, boundaries[index + 1].Start)
                                               : execEnd;
                CodeEntryEvidence entry;
                entry.Start = boundary.Start;
                // 尾部 CANTUNWIND 是非精确上界证据，不能独立成为入口
                // 但同址若有 STT_FUNC 需要与其合并，不能用零长度边界遮掉独立入口证据
                entry.End = unwindEnd;
                entry.Source = boundary.CantUnwind ? "arm-exidx-cantunwind-boundary" : "arm-exidx-boundary";
                entry.Confidence = CodeEvidenceConfidence::Inferred;
                const CodeRange *range = RangeAt(baseRanges, boundary.Start);
                if (!range || range->Conflicted || range->Mode == CodeMode::Data)
                {
                    entry.Mode = range && range->Mode == CodeMode::Data ? CodeMode::Data : CodeMode::Unknown;
                    entry.Conflicted = range && range->Conflicted;
                    entry.Confidence = CodeEvidenceConfidence::Unknown;
                    set.Entries.push_back(std::move(entry));
                    continue;
                }
                const bool explicitMode = range->HasConfirmedMode();
                const auto function = std::lower_bound(metadata.Functions.begin(), metadata.Functions.end(), boundary.Start,
                                                       [](const auto &value, uint64_t address)
                                                       { return value.Start < address; });
                const bool directFunction = function != metadata.Functions.end() && function->Start == boundary.Start;
                CodeMode mode = explicitMode ? range->Mode : boundary.Thumb ? CodeMode::Thumb
                                                                            : CodeMode::Unknown;
                bool conflicted = boundary.ThumbConflict ||
                                  (explicitMode && boundary.Thumb && mode != CodeMode::Thumb);
                StrictPrologue prologue;
                uint64_t probeEnd = unwindEnd;
                auto hard = std::lower_bound(baseRanges.begin(), baseRanges.end(), boundary.Start,
                                             [](const auto &value, uint64_t address)
                                             { return value.End <= address; });
                for (; hard != baseRanges.end() && hard->Start < probeEnd; ++hard)
                    if (hard->Conflicted || hard->Mode == CodeMode::Data ||
                        (mode != CodeMode::Unknown && hard->HasConfirmedMode() && hard->Mode != mode))
                    {
                        probeEnd = std::max(boundary.Start, hard->Start);
                        break;
                    }
                // 显式模式不能被偶然碰撞的另一 ISA push 编码改写
                if (!conflicted && boundary.DescriptorValid &&
                    !trailingCantUnwind &&
                    (mode == CodeMode::Unknown || (boundary.CantUnwind && !directFunction)))
                    prologue = ProbeStrictPrologue(memory, boundary.Start, probeEnd, set.Stats, metadata);
                const bool matchingPrologue = prologue.Mode != CodeMode::Unknown &&
                                              (mode == CodeMode::Unknown || mode == prologue.Mode);
                if (mode == CodeMode::Unknown && matchingPrologue)
                    mode = prologue.Mode;
                const bool trusted = boundary.DescriptorValid && !conflicted && mode != CodeMode::Unknown &&
                                     (!boundary.CantUnwind || directFunction ||
                                      (!trailingCantUnwind && matchingPrologue));
                entry.Mode = conflicted ? CodeMode::Unknown : mode;
                entry.Conflicted = conflicted;
                if (trusted)
                {
                    entry.End = unwindEnd;
                    entry.Confidence = CodeEvidenceConfidence::Corroborated;
                    entry.Source = boundary.CantUnwind ? "arm-exidx-cantunwind" : "arm-exidx";
                    entry.Source += directFunction ? "+func" : explicitMode ? "+mapping"
                                                           : boundary.Thumb ? "+thumb-bit"
                                                                            : "+strict-prologue";
                    if (matchingPrologue)
                        entry.Source += "+" + std::string(prologue.Source);
                    const uint64_t bytes = matchingPrologue ? prologue.Bytes : mode == CodeMode::Thumb ? 2
                                                                                                       : 4;
                    AddSpan(spans, executable, boundary.Start, std::min(unwindEnd, boundary.Start + bytes), mode,
                            explicitMode || boundary.Thumb ? CodeEvidenceConfidence::Authoritative
                                                           : CodeEvidenceConfidence::Corroborated,
                            entry.Source + "-entry-mode", 2);
                }
                else if (conflicted)
                {
                    entry.Confidence = CodeEvidenceConfidence::Unknown;
                    entry.Source += "+mode-conflict";
                    AddSpan(spans, executable, boundary.Start, std::min(unwindEnd, boundary.Start + 2), CodeMode::Unknown,
                            CodeEvidenceConfidence::Unknown, "arm-exidx-mode-conflict", 2, false, true);
                }
                set.Entries.push_back(std::move(entry));
            }
        }

        void FinalizeEntries(CodeRangeSet &set)
        {
            std::sort(set.Entries.begin(), set.Entries.end(), [](const auto &a, const auto &b)
                      { return std::tie(a.Start, a.Source, a.Mode, a.End) < std::tie(b.Start, b.Source, b.Mode, b.End); });
            std::vector<uint64_t> starts;
            for (const auto &entry : set.Entries)
                if (starts.empty() || starts.back() != entry.Start)
                    starts.push_back(entry.Start);
            for (auto &entry : set.Entries)
            {
                const CodeRange *range = RangeAt(set.Ranges, entry.Start);
                if (!range || range->Conflicted || range->Mode == CodeMode::Data ||
                    (range->HasConfirmedMode() && entry.Mode != CodeMode::Unknown && range->Mode != entry.Mode))
                {
                    entry.Conflicted = range && (range->Conflicted || range->Mode == CodeMode::Data ||
                                                 (entry.Mode != CodeMode::Unknown && range->Mode != entry.Mode));
                    entry.Mode = CodeMode::Unknown;
                    entry.Confidence = CodeEvidenceConfidence::Unknown;
                    entry.ExtentPrecise = false;
                    entry.Source += "+unusable-mode";
                }
                const auto next = std::upper_bound(starts.begin(), starts.end(), entry.Start);
                if (next != starts.end() && *next < entry.End)
                {
                    entry.End = *next;
                    entry.ExtentPrecise = false;
                }
                auto at = std::lower_bound(set.Ranges.begin(), set.Ranges.end(), entry.Start,
                                           [](const auto &value, uint64_t address)
                                           { return value.End <= address; });
                for (; at != set.Ranges.end() && at->Start < entry.End; ++at)
                {
                    const bool hardBoundary = at->Conflicted || at->Mode == CodeMode::Data ||
                                              (at->HasConfirmedMode() && at->Mode != entry.Mode);
                    if (hardBoundary)
                    {
                        entry.End = std::max(entry.Start, at->Start);
                        entry.ExtentPrecise = false;
                        break;
                    }
                }
                if (entry.Source.starts_with("arm-exidx"))
                {
                    if (entry.CanUseForContract())
                        ++set.Stats.TrustedExidxEntries;
                    else
                        ++set.Stats.UncorroboratedExidx;
                }
                else if (entry.CanUseForContract())
                    ++set.Stats.TrustedFunctionEntries;
            }
        }
    } // namespace

    CodeRangeSet RecoverCodeRanges(const MemoryView &memory, const module::ModuleImage &module, std::string &error)
    {
        error.clear();
        CodeRangeSet set;
        detail::MappedElfCodeEvidence metadata(memory, module, set);
        if (!metadata.Initialize(error))
        {
            set.Complete = false;
            return set;
        }
        const auto executable = ExecutableRanges(module);
        if (executable.empty())
        {
            error = "no-readable-executable-range";
            set.Complete = false;
            return set;
        }
        metadata.Collect();
        std::vector<ModeSpan> spans;
        const bool arm64 = module.architecture == module::ModuleArchitecture::Arm64;
        for (const auto &range : executable)
            AddSpan(spans, executable, range.Start, range.End, arm64 ? CodeMode::Arm64 : CodeMode::Unknown,
                    arm64 ? CodeEvidenceConfidence::Authoritative : CodeEvidenceConfidence::Unknown,
                    arm64 ? "executable-segment-arm64" : "executable-segment", 0);
        AddMappingSpans(metadata, executable, spans);
        AddFunctionEntries(metadata, executable, spans, set);
        if (!metadata.Exidx.empty())
        {
            const auto baseRanges = ResolveRanges(spans);
            AddExidxEntries(memory, metadata, executable, baseRanges, spans, set);
        }
        set.Ranges = ResolveRanges(spans);
        FinalizeEntries(set);
        set.Source = metadata.Functions.empty() && metadata.Mappings.empty() && metadata.Exidx.empty()
                         ? "executable-segment"
                         : "mapped-elf-code-evidence";
        set.Precise = !set.Ranges.empty();
        for (const auto &range : set.Ranges)
        {
            const uint64_t bytes = range.End - range.Start;
            set.Stats.ExecutableBytes += bytes;
            set.Precise = set.Precise && range.Precise;
            if (range.Conflicted)
            {
                ++set.Stats.ConflictRanges;
                ++set.UnknownModeRanges;
                set.Stats.ConflictBytes += bytes;
            }
            else if (range.Mode == CodeMode::Data)
            {
                ++set.Stats.DataRanges;
                set.Stats.DataBytes += bytes;
            }
            else if (range.HasConfirmedMode())
                set.Stats.KnownModeBytes += bytes;
            else
            {
                ++set.UnknownModeRanges;
                set.Stats.UnknownModeBytes += bytes;
            }
        }
        if (set.Stats.UncorroboratedExidx)
            metadata.Note("arm-exidx-boundaries-without-trusted-entry-corroboration");
        if (set.Stats.ConflictRanges)
            metadata.Note("conflicting-code-modes-or-data-at-entry");
        if (set.Stats.UnknownModeBytes)
            metadata.Note("executable-byte-mode-coverage-incomplete");
        return set;
    }
} // namespace nextdumper::analysis
