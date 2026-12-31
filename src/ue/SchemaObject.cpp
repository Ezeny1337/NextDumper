#include "ProbeContext.hpp"
#include "UObjectOuterValidation.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <string_view>
#include <unordered_set>

namespace nextdumper::ue::schema_probe
{
    namespace
    {
        std::string HexAddress(uintptr_t value)
        {
            std::array<char, 2 + sizeof(uintptr_t) * 2> buffer{};
            buffer[0] = '0';
            buffer[1] = 'x';
            const auto converted = std::to_chars(buffer.data() + 2, buffer.data() + buffer.size(), value, 16);
            return converted.ec == std::errc{} ? std::string(buffer.data(), converted.ptr) : std::string("0x0");
        }

        // 记录失败影响了几个样本，失败操作数不能直接当作候选尚可命中的对象数
        class CandidateReadSample
        {
        public:
            CandidateReadSample(const IMemorySource &memory, size_t &unknownSamples)
                : memory_(memory), unknownSamples_(unknownSamples), failuresBefore_(memory.Stats().failures) {}
            ~CandidateReadSample()
            {
                unknownSamples_ += memory_.Stats().failures != failuresBefore_;
            }

        private:
            const IMemorySource &memory_;
            size_t &unknownSamples_;
            uint64_t failuresBefore_;
        };

        class RequiredUObjectReads
        {
        public:
            RequiredUObjectReads(const IMemorySource &memory, SchemaResolutionReport &report)
                : memory_(memory), report_(report), failuresBefore_(memory.Stats().failures) {}
            ~RequiredUObjectReads()
            {
                if (memory_.Stats().failures != failuresBefore_)
                {
                    report_.requiredReadFailed = true;
                    report_.evidenceComplete = false;
                    report_.failures.push_back("selected UObject layout required recheck contains failed reads");
                }
            }

        private:
            const IMemorySource &memory_;
            SchemaResolutionReport &report_;
            uint64_t failuresBefore_;
        };

        class FreshMemorySource final : public IMemorySource
        {
        public:
            explicit FreshMemorySource(const IMemorySource &source) : source_(source) {}

            bool IsInitialized() const override { return source_.IsInitialized(); }
            pid_t ProcessId() const override { return source_.ProcessId(); }
            uint64_t AddressSpaceGeneration() const override { return source_.AddressSpaceGeneration(); }
            bool RefreshAddressSpace() override { return false; }
            bool IsReadable(uintptr_t address, size_t size) const override { return source_.IsReadable(address, size); }
            bool IsExecutable(uintptr_t address, size_t size) const override { return source_.IsExecutable(address, size); }
            memory::ReadResult ReadBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return source_.ReadFreshBytes(address, buffer, size);
            }
            memory::ReadResult ReadFreshBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return source_.ReadFreshBytes(address, buffer, size);
            }
            const memory::ReadStats &Stats() const override { return source_.Stats(); }
            std::span<const memory::MemoryRegion> Regions() const override { return source_.Regions(); }
            std::string ProcessName() const override { return source_.ProcessName(); }
            memory::ReadPerformance *Performance() const override { return source_.Performance(); }
            bool ReadBatch(std::span<const memory::ReadRequest> requests,
                           std::span<memory::ReadResult> results,
                           bool = false) const override
            {
                return source_.ReadBatch(requests, results, true);
            }

        private:
            const IMemorySource &source_;
        };
    } // namespace

    std::optional<uintptr_t> SchemaProbeContext::FindObjectByName(const EngineSchema &schema,
                                                                  const std::string &name) const
    {
        if (name.empty())
            return std::nullopt;
        if (!bootstrap_ || !bootstrap_->IsValid())
            return std::nullopt;
        return session_.FindNamed(schema, name);
    }

    bool SchemaProbeContext::FindPointerField(uintptr_t first,
                                              uintptr_t expected,
                                              int32_t minOffset,
                                              int32_t maxOffset,
                                              int32_t &result) const
    {
        if (first == 0 || expected == 0 || minOffset < 0 || maxOffset < minOffset)
            return false;
        for (int32_t offset = minOffset; offset <= maxOffset; offset += static_cast<int32_t>(sizeof(uintptr_t)))
        {
            const auto address = Add(first, offset);
            if (!address)
                continue;
            uintptr_t value = 0;
            if (ReadPointer(memory_, *address, value) && value == expected)
            {
                result = offset;
                return true;
            }
        }
        return false;
    }

    bool SchemaProbeContext::FindInt32Field(uintptr_t object,
                                            int32_t expected,
                                            int32_t minOffset,
                                            int32_t maxOffset,
                                            int32_t &result) const
    {
        if (object == 0 || minOffset < 0 || maxOffset < minOffset)
            return false;
        for (int32_t offset = minOffset; offset <= maxOffset; offset += 4)
        {
            const auto address = Add(object, offset);
            if (!address)
                continue;
            int32_t value = 0;
            if (memory_.Read(*address, value) && value == expected)
            {
                result = offset;
                return true;
            }
        }
        return false;
    }

    bool SchemaProbeContext::ResolveUObjectSchema(EngineSchema &schema, SchemaResolutionReport &report) const
    {
        report.candidateReadsClassified = true;
        // 前两个具有不同 InternalIndex 值的存活对象提供了一个保守的 bootstrap 基准
        // 具体的 class/name/outer 语义将在后续进行验证，本阶段绝不接受单个偶然碰巧相等的整数
        if (!bootstrap_ || !bootstrap_->IsValid())
        {
            report.failures.push_back(bootstrap_ && !bootstrap_->failure.empty()
                                          ? bootstrap_->failure
                                          : "schema bootstrap is unavailable");
            return false;
        }

        const auto &samples = bootstrap_->objectSamples;
        const auto &uobjectHint = binding_.uobject;
        const bool hasUObjectHint = uobjectHint.has_value() && uobjectHint->IsValid();
        if (hasUObjectHint)
        {
            report.evidence.push_back("UObject layout hint from analysis name=" +
                                      std::to_string(uobjectHint->name) +
                                      " index=" + std::to_string(uobjectHint->internalIndex) +
                                      " class=" + std::to_string(uobjectHint->classPointer) +
                                      " outer=" + std::to_string(uobjectHint->outer));
        }
        else
        {
            report.evidence.push_back("UObject layout hint absent; offsets resolved from object samples");
        }

        schema.fname = {};
        schema.fname.comparisonIndex = 0;
        schema.fname.size = 0x8;
        schema.fname.numberLayout = FNameNumberLayout::Inline;
        schema.fname.displayLayout = FNameDisplayLayout::None;
        schema.fname.displayIndex = -1;
        schema.fname.number = 0x4;

        const NameStoreReader bootstrapNames(memory_, binding_.nameRoot.address, binding_.names, binding_.decode,
                                             schema.fname, schema.features, true);

        // 通过已验证的 name 容器解码候选的 int32 值，以此定位 FName 字段
        // 一个有效的字段必须能在多个互不相关的 UObject 上生成合理的名称，而绝不能仅仅依靠单个可读的索引
        static constexpr const char *knownNames[] = {
            "None", "Object", "Class", "Struct", "Field", "Package", "Function",
            "ScriptStruct", "Guid", "Color", "Vector", "World", "Engine"};
        struct NameOffsetCandidate
        {
            int32_t offset = -1;
            int32_t hits = 0;
            int32_t knownHits = 0;
            int32_t uniqueHits = 0;
            int32_t indexAliasHits = 0;
            size_t unknownSamples = 0;
            std::vector<std::string> samples;
        };
        std::vector<NameOffsetCandidate> nameOffsetCandidates;
        for (int32_t offset = 0; offset <= 0x70; offset += 4)
        {
            // FName 在 UE5 的 outline-number 配置下可以只有一个 4 字节的 ComparisonIndex
            // 因此候选必须按 uint32 对齐扫描，完整的 Name/Outer/内存关系验证负责排除半字段误报

            int32_t hits = 0;
            int32_t knownHits = 0;
            int32_t indexAliasHits = 0;
            size_t unknownSamples = 0;
            std::unordered_set<std::string> uniqueNames;
            std::vector<std::string> candidateSamples;
            for (const auto &[index, object] : samples)
            {
                CandidateReadSample readSample(memory_, unknownSamples);
                int32_t rawNameIndex = 0;
                const auto address = Add(object, offset);
                if (!address || !memory_.Read(*address, rawNameIndex))
                    continue;
                rawNameIndex = binding_.decode.nameIndex(rawNameIndex, *address);
                const auto name = bootstrapNames.ReadName(rawNameIndex);
                if (name && !name->empty())
                {
                    ++hits;
                    if (rawNameIndex == index)
                        ++indexAliasHits;
                    uniqueNames.insert(*name);
                    for (const char *known : knownNames)
                    {
                        if (*name == known)
                        {
                            ++knownHits;
                            break;
                        }
                    }
                    if (candidateSamples.size() < 8)
                    {
                        candidateSamples.push_back("object_index=" + std::to_string(index) +
                                                   " raw_name_index=" + std::to_string(rawNameIndex) +
                                                   " name=" + *name);
                    }
                }
            }
            const int32_t uniqueHits = static_cast<int32_t>(uniqueNames.size());
            // 相比于重复命中一小组已知常量，算法应优先选择具有名称多样性的方案
            // 真正的 UObject::Name 字段应当展现出许多不同的对象名称，包含零值或重复 bookkeeping values 的字段
            // 绝不能仅仅因为这些值能解码为已知名称就胜出
            const int32_t candidateScore = uniqueHits * 100 + knownHits * 20 + hits + 10;
            if (hits > 0)
            {
                report.evidence.push_back("UObject::Name candidate offset=" + std::to_string(offset) +
                                          " hits=" + std::to_string(hits) +
                                          " unique_names=" + std::to_string(uniqueHits) +
                                          " known_names=" + std::to_string(knownHits) +
                                          " index_aliases=" + std::to_string(indexAliasHits) +
                                          " unreadable_samples=" + std::to_string(unknownSamples) +
                                          " diagnostic_score=" + std::to_string(candidateScore));
            }
            const size_t possibleHits = std::min(samples.size(), static_cast<size_t>(hits) + unknownSamples);
            if (possibleHits >= 8 && static_cast<size_t>(indexAliasHits) * 10 >= possibleHits * 9)
            {
                report.evidence.push_back("UObject::Name candidate rejected; index aliases dominate offset=" +
                                          std::to_string(offset) + " aliases=" + std::to_string(indexAliasHits) +
                                          " valid_names=" + std::to_string(hits));
                continue;
            }
            if (possibleHits >= 8 && static_cast<size_t>(knownHits) + unknownSamples >= 1 &&
                static_cast<size_t>(uniqueHits) + unknownSamples >= 8)
                nameOffsetCandidates.push_back({offset, hits, knownHits, uniqueHits, indexAliasHits,
                                                unknownSamples, candidateSamples});
        }
        if (nameOffsetCandidates.empty())
        {
            report.failures.push_back("UObject::Name has no candidate meeting the cross-object name evidence gates");
            return false;
        }
        struct FNameLayoutCandidate
        {
            int32_t size = 0;
            bool casePreserving = false;
            bool outlineNumber = false;
            FNameDisplayLayout displayLayout = FNameDisplayLayout::None;
            int32_t comparisonHits = 0;
            size_t comparisonUnknown = 0;
            size_t unknownSamples = 0;
            int32_t knownNameHits = 0;
            int32_t nameIndexAliasHits = 0;
            int32_t displayHits = 0;
            int32_t displayConsistentHits = 0;
            int32_t displayMismatchHits = 0;
            int32_t displayNoneHits = 0;
            int32_t displayUnicodeUnresolved = 0;
            int32_t numberReadable = 0;
            int32_t nonZeroNumberHits = 0;
            int32_t numberIndexHits = 0;
            int32_t outlinedNumberHits = 0;
            int32_t matchingOutlinedDisplayNumbers = 0;
            int32_t uniqueNames = 0;

            [[nodiscard]] FNameSchema Schema() const
            {
                FNameSchema result;
                result.comparisonIndex = 0;
                result.size = size;
                result.numberLayout = outlineNumber ? FNameNumberLayout::Outlined : FNameNumberLayout::Inline;
                result.displayLayout = displayLayout;
                result.displayIndex = casePreserving
                                          ? (outlineNumber || displayLayout == FNameDisplayLayout::BeforeNumber ? 0x4 : 0x8)
                                          : -1;
                result.number = outlineNumber
                                    ? -1
                                    : (displayLayout == FNameDisplayLayout::BeforeNumber ? 0x8 : 0x4);
                return result;
            }

            [[nodiscard]] FNamePhysicalLayout PhysicalLayout() const
            {
                return GetFNamePhysicalLayout(Schema());
            }
        };
        struct UObjectHeaderCandidate
        {
            struct OuterSampleTrace
            {
                int32_t index = -1;
                uintptr_t object = 0;
                uintptr_t rawOuter = 0;
                uintptr_t outer = 0;
                bool outerRead = false;
                bool outerNameReadable = false;
                bool outerStored = false;
                uintptr_t outerClass = 0;
                bool outerClassStored = false;
            };
            struct JointSampleTrace
            {
                int32_t index = -1;
                uintptr_t object = 0;
                std::string outcome;
                std::string objectName;
                uint32_t flags = 0;
                bool flagsRead = false;
                bool flagsValid = false;
                bool objectStored = false;
                uintptr_t classObject = 0;
                bool classStored = false;
                std::string className;
                uintptr_t metaClass = 0;
                bool metaStored = false;
                bool metaNameIsClass = false;
                uintptr_t rawOuter = 0;
                uintptr_t outer = 0;
                bool outerNameReadable = false;
                bool outerStored = false;
                uintptr_t outerClass = 0;
                bool outerClassStored = false;
            };

            NameOffsetCandidate name;
            FNameLayoutCandidate fname;
            int32_t internalIndex = -1;
            int32_t classPointer = -1;
            int32_t outer = -1;
            int32_t flags = -1;
            size_t indexMatches = 0;
            size_t classMatches = 0;
            size_t metaClassMatches = 0;
            size_t uniqueClassNames = 0;
            size_t jointValidSamples = 0;
            size_t jointUniqueNames = 0;
            size_t jointUniqueClassNames = 0;
            size_t outerStoreMatches = 0;
            size_t outerClassMatches = 0;
            size_t outerNonNull = 0;
            size_t outerNulls = 0;
            size_t flagMatches = 0;
            size_t flagsTested = 0;
            size_t defaultNamed = 0;
            size_t flagsDefaultTested = 0;
            size_t flagsDefaultFlagged = 0;
            size_t jointDefaultNamed = 0;
            size_t jointDefaultTested = 0;
            size_t jointDefaultFlagged = 0;
            size_t jointNonDefaultTested = 0;
            size_t jointNonDefaultFlagged = 0;
            size_t jointExactBootstrapFlags = 0;
            bool jointFlagsValid = false;
            bool prefixReadUnknown = false;
            std::string outerRelation;
            std::vector<std::string> jointClassNameExamples;
            std::vector<OuterSampleTrace> outerSampleTrace;
            std::vector<JointSampleTrace> jointSampleTrace;
        };
        std::vector<UObjectHeaderCandidate> uobjectHeaderCandidates;
        const auto describeHeaderCandidate = [](const UObjectHeaderCandidate &candidate)
        {
            const FNameSchema fname = candidate.fname.Schema();
            std::string trace;
            for (const UObjectHeaderCandidate::OuterSampleTrace &sample : candidate.outerSampleTrace)
            {
                if (!trace.empty())
                    trace += ";";
                trace += "i=" + std::to_string(sample.index) +
                         ",obj=" + HexAddress(sample.object) +
                         ",raw=" + HexAddress(sample.rawOuter) +
                         ",outer=" + HexAddress(sample.outer) +
                         ",read=" + std::to_string(sample.outerRead) +
                         ",name=" + std::to_string(sample.outerNameReadable) +
                         ",store=" + std::to_string(sample.outerStored) +
                         ",class=" + HexAddress(sample.outerClass) +
                         ",class_store=" + std::to_string(sample.outerClassStored);
            }
            std::string classNames;
            for (const std::string &name : candidate.jointClassNameExamples)
            {
                if (!classNames.empty())
                    classNames += "|";
                classNames += name.substr(0, 48);
            }
            std::string jointSamples;
            for (const UObjectHeaderCandidate::JointSampleTrace &sample : candidate.jointSampleTrace)
            {
                if (!jointSamples.empty())
                    jointSamples += ";";
                jointSamples += "i=" + std::to_string(sample.index) +
                                ",obj=" + HexAddress(sample.object) +
                                ",stage=" + sample.outcome +
                                ",name=" + (sample.objectName.empty() ? std::string("-") : sample.objectName) +
                                ",flags=" + std::to_string(sample.flags) +
                                ",flags_read=" + std::to_string(sample.flagsRead) +
                                ",flags_ok=" + std::to_string(sample.flagsValid) +
                                ",index_store=" + std::to_string(sample.objectStored) +
                                ",class=" + HexAddress(sample.classObject) +
                                ",class_store=" + std::to_string(sample.classStored) +
                                ",class_name=" + (sample.className.empty() ? std::string("-") : sample.className) +
                                ",meta=" + HexAddress(sample.metaClass) +
                                ",meta_store=" + std::to_string(sample.metaStored) +
                                ",meta_is_Class=" + std::to_string(sample.metaNameIsClass) +
                                ",raw_outer=" + HexAddress(sample.rawOuter) +
                                ",outer=" + HexAddress(sample.outer) +
                                ",outer_name=" + std::to_string(sample.outerNameReadable) +
                                ",outer_store=" + std::to_string(sample.outerStored) +
                                ",outer_class=" + HexAddress(sample.outerClass) +
                                ",outer_class_store=" + std::to_string(sample.outerClassStored);
            }
            return "name=" + std::to_string(candidate.name.offset) +
                   " name_hits=" + std::to_string(candidate.name.hits) +
                   " name_unique=" + std::to_string(candidate.name.uniqueHits) +
                   " name_known=" + std::to_string(candidate.name.knownHits) +
                   " fname_size=" + std::to_string(candidate.fname.size) +
                   " fname_case=" + std::to_string(candidate.fname.casePreserving) +
                   " fname_outline=" + std::to_string(candidate.fname.outlineNumber) +
                   " fname_display_layout=" + std::to_string(static_cast<int>(candidate.fname.displayLayout)) +
                   " fname_comparison_offset=0" +
                   " fname_display_offset=" + std::to_string(fname.displayIndex) +
                   " fname_number_offset=" + std::to_string(fname.number) +
                   " comparison_hits=" + std::to_string(candidate.fname.comparisonHits) +
                   " display_hits=" + std::to_string(candidate.fname.displayHits) +
                   " display_consistent=" + std::to_string(candidate.fname.displayConsistentHits) +
                   " display_mismatch=" + std::to_string(candidate.fname.displayMismatchHits) +
                   " fname_unique_names=" + std::to_string(candidate.fname.uniqueNames) +
                   " number_readable=" + std::to_string(candidate.fname.numberReadable) +
                   " number_index_matches=" + std::to_string(candidate.fname.numberIndexHits) +
                   " outlined_number_hits=" + std::to_string(candidate.fname.outlinedNumberHits) +
                   " index=" + std::to_string(candidate.internalIndex) +
                   " index_matches=" + std::to_string(candidate.indexMatches) +
                   " class=" + std::to_string(candidate.classPointer) +
                   " class_matches=" + std::to_string(candidate.classMatches) +
                   " meta_class_matches=" + std::to_string(candidate.metaClassMatches) +
                   " class_unique=" + std::to_string(candidate.uniqueClassNames) +
                   " outer=" + std::to_string(candidate.outer) +
                   " outer_nonnull=" + std::to_string(candidate.outerNonNull) +
                   " outer_nulls=" + std::to_string(candidate.outerNulls) +
                   " outer_store=" + std::to_string(candidate.outerStoreMatches) +
                   " outer_class_store=" + std::to_string(candidate.outerClassMatches) +
                   " outer_relation={" + candidate.outerRelation + "}" +
                   " flags=" + std::to_string(candidate.flags) +
                   " flags_hits=" + std::to_string(candidate.flagMatches) +
                   " flags_tested=" + std::to_string(candidate.flagsTested) +
                   " default_named=" + std::to_string(candidate.defaultNamed) +
                   " flags_default_tested=" + std::to_string(candidate.flagsDefaultTested) +
                   " flags_default_flagged=" + std::to_string(candidate.flagsDefaultFlagged) +
                   " joint_valid=" + std::to_string(candidate.jointValidSamples) +
                   " joint_unique_names=" + std::to_string(candidate.jointUniqueNames) +
                   " joint_unique_classes=" + std::to_string(candidate.jointUniqueClassNames) +
                   " joint_class_names=" + (classNames.empty() ? std::string("none") : classNames) +
                   " joint_default_named=" + std::to_string(candidate.jointDefaultNamed) +
                   " joint_default_tested=" + std::to_string(candidate.jointDefaultTested) +
                   " joint_default_flagged=" + std::to_string(candidate.jointDefaultFlagged) +
                   " joint_nondefault_tested=" + std::to_string(candidate.jointNonDefaultTested) +
                   " joint_nondefault_flagged=" + std::to_string(candidate.jointNonDefaultFlagged) +
                   " joint_exact_flags=" + std::to_string(candidate.jointExactBootstrapFlags) +
                   " joint_flags_valid=" + std::to_string(candidate.jointFlagsValid) +
                   " outer_samples=[" + (trace.empty() ? std::string("none") : trace) + "]" +
                   " joint_samples=[" + (jointSamples.empty() ? std::string("none") : jointSamples) + "]";
        };
        const std::array<FNameLayoutCandidate, 5> layoutSeeds = {
            FNameLayoutCandidate{0x8, false, false, FNameDisplayLayout::None},
            FNameLayoutCandidate{0xC, true, false, FNameDisplayLayout::BeforeNumber},
            FNameLayoutCandidate{0xC, true, false, FNameDisplayLayout::AfterNumber},
            FNameLayoutCandidate{0x4, false, true, FNameDisplayLayout::None},
            FNameLayoutCandidate{0x8, true, true, FNameDisplayLayout::AfterNumber},
        };
        const std::unordered_set<uintptr_t> sampleObjects = [&samples]()
        {
            std::unordered_set<uintptr_t> result;
            for (const auto &[index, object] : samples)
            {
                (void)index;
                result.insert(object);
            }
            return result;
        }();
        const int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
        const auto asciiEqualIgnoreCase = [](const std::string &left, const std::string &right)
        {
            if (left.size() != right.size())
                return false;
            for (size_t index = 0; index < left.size(); ++index)
            {
                const auto lower = [](char value)
                {
                    return value >= 'A' && value <= 'Z' ? static_cast<char>(value - 'A' + 'a') : value;
                };
                if (lower(left[index]) != lower(right[index]))
                    return false;
            }
            return true;
        };
        struct KnownFieldSpan
        {
            int32_t offset = -1;
            int32_t size = 0;
        };
        std::vector<KnownFieldSpan> knownFieldSpans;
        // Flags 搜索发生在 class/outer/name/index 都已确定之后
        // 这些字段占据的字节区间不可能同时属于 Flags
        // 把已解析的字段全部纳入重叠检查，可以排除落在指针高 32 位或其他字段内部的候选
        const auto addKnownField = [&](int32_t offset, int32_t size)
        {
            if (offset < 0 || size <= 0)
                return;
            knownFieldSpans.push_back({offset, size});
        };
        const auto overlapsKnownField = [&](int32_t offset, int32_t size)
        {
            for (const KnownFieldSpan &span : knownFieldSpans)
            {
                if (span.offset < 0 || span.size <= 0)
                    continue;
                if (offset < span.offset + span.size && span.offset < offset + size)
                    return true;
            }
            return false;
        };
        const auto hasPositiveDisplayEvidence = [](const FNameLayoutCandidate &candidate)
        {
            return candidate.displayConsistentHits > 0 && candidate.displayMismatchHits == 0 &&
                   candidate.displayNoneHits == 0;
        };
        const size_t minimumAssociatedSamples = std::max<size_t>(5, (samples.size() * 4 + 4) / 5);
        constexpr size_t kMaxJointCandidateChecks = 262144;
        size_t jointCandidateChecks = 0;
        size_t unresolvedReadCandidates = 0;
        const auto unresolvedCandidate = [&](std::string_view stage, int32_t offset, size_t observed, size_t unknown)
        {
            ++unresolvedReadCandidates;
            report.evidence.push_back("UObject candidate remains unresolved after failed reads; stage=" +
                                      std::string(stage) + " offset=" + std::to_string(offset) +
                                      " observed=" + std::to_string(observed) +
                                      " unreadable_samples=" + std::to_string(unknown));
        };
        size_t semanticNameFNameCandidates = 0;
        size_t indexCandidateOffsets = 0;
        size_t classCandidatesPassed = 0;
        size_t outerCandidatesPassed = 0;
        size_t flagsCandidatesPassed = 0;
        size_t completeTuplesFound = 0;
        int32_t bestClassOffset = -1;
        size_t bestClassMatches = 0;
        size_t bestClassUniqueNames = 0;
        int32_t bestOuterOffset = -1;
        size_t bestOuterNonNull = 0;
        size_t bestOuterStoreMatches = 0;
        size_t bestOuterClassMatches = 0;
        int32_t bestFlagsOffset = -1;
        size_t bestFlagsTested = 0;
        size_t bestFlagsHits = 0;
        size_t bestFlagsDefaultTested = 0;
        size_t bestFlagsDefaultFlagged = 0;
        for (const NameOffsetCandidate &nameCandidate : nameOffsetCandidates)
        {
            for (FNameLayoutCandidate candidate : layoutSeeds)
            {
                const FNameSchema candidateSchema = candidate.Schema();
                EngineFeatures candidateFeatures{};
                candidateFeatures.casePreservingName = candidate.casePreserving;
                candidateFeatures.outlineNumberName = candidate.outlineNumber;
                candidateFeatures.fnameDisplayLayout = candidate.displayLayout;
                if (!IsValidFNameLayout(candidateSchema, candidateFeatures))
                    continue;
                const NameStoreReader candidateNames(memory_, binding_.nameRoot.address, binding_.names,
                                                     binding_.decode, candidateSchema, candidateFeatures,
                                                     candidate.outlineNumber);
                std::unordered_set<std::string> candidateNamesSeen;
                for (const auto &[index, object] : samples)
                {
                    CandidateReadSample readSample(memory_, candidate.unknownSamples);
                    if (++jointCandidateChecks > kMaxJointCandidateChecks)
                    {
                        report.budgetExhausted = true;
                        report.searchComplete = false;
                        report.evidenceComplete = false;
                        report.failures.push_back("UObject joint candidate search reached its bounded sample-check limit");
                        return false;
                    }
                    const auto address = Add(object, nameCandidate.offset);
                    int32_t rawComparisonIndex = 0;
                    if (!address || !memory_.Read(*address, rawComparisonIndex))
                    {
                        candidate.comparisonUnknown += address.has_value();
                        continue;
                    }
                    rawComparisonIndex = binding_.decode.nameIndex(rawComparisonIndex, *address);
                    const uint64_t comparisonFailuresBefore = memory_.Stats().failures;
                    const auto comparisonName = candidateNames.ReadName(rawComparisonIndex);
                    if (!comparisonName && memory_.Stats().failures != comparisonFailuresBefore)
                        ++candidate.comparisonUnknown;
                    std::optional<uint32_t> comparisonNumber;
                    if (candidate.outlineNumber)
                        comparisonNumber = candidateNames.ReadOutlinedNumber(rawComparisonIndex);
                    if (comparisonNumber)
                        ++candidate.outlinedNumberHits;
                    if (comparisonName && !comparisonName->empty())
                    {
                        ++candidate.comparisonHits;
                        if (rawComparisonIndex == index)
                            ++candidate.nameIndexAliasHits;
                        candidateNamesSeen.insert(*comparisonName);
                        candidate.knownNameHits += std::any_of(std::begin(knownNames), std::end(knownNames),
                                                               [&](const char *known)
                                                               { return *comparisonName == known; });
                    }

                    if (candidateSchema.displayIndex >= 0)
                    {
                        const auto displayAddress = Add(*address, candidateSchema.displayIndex);
                        int32_t rawDisplayIndex = 0;
                        if (displayAddress && memory_.Read(*displayAddress, rawDisplayIndex))
                        {
                            rawDisplayIndex = binding_.decode.nameIndex(rawDisplayIndex, *displayAddress);
                            const auto displayName = candidateNames.ReadName(rawDisplayIndex);
                            std::optional<uint32_t> displayNumber;
                            if (candidate.outlineNumber)
                                displayNumber = candidateNames.ReadOutlinedNumber(rawDisplayIndex);
                            if (comparisonNumber && displayNumber && *comparisonNumber == *displayNumber)
                                ++candidate.matchingOutlinedDisplayNumbers;
                            if (displayName && !displayName->empty())
                            {
                                ++candidate.displayHits;
                                if (comparisonName && asciiEqualIgnoreCase(*displayName, *comparisonName))
                                    ++candidate.displayConsistentHits;
                                else if (comparisonName &&
                                         (!std::all_of(displayName->begin(), displayName->end(),
                                                       [](unsigned char value)
                                                       { return value < 0x80; }) ||
                                          !std::all_of(comparisonName->begin(), comparisonName->end(),
                                                       [](unsigned char value)
                                                       { return value < 0x80; })))
                                    ++candidate.displayUnicodeUnresolved;
                                else if (comparisonName && asciiEqualIgnoreCase(*displayName, "None"))
                                    ++candidate.displayNoneHits;
                                else if (comparisonName)
                                    ++candidate.displayMismatchHits;
                            }
                        }
                    }

                    if (candidateSchema.number >= 0)
                    {
                        const auto numberAddress = Add(*address, candidateSchema.number);
                        uint32_t number = 0;
                        if (numberAddress && memory_.Read(*numberAddress, number))
                        {
                            number = binding_.decode.nameNumber(number, *numberAddress);
                            ++candidate.numberReadable;
                            candidate.nonZeroNumberHits += number != 0;
                            candidate.numberIndexHits += number == static_cast<uint32_t>(index);
                        }
                    }
                }
                candidate.uniqueNames = static_cast<int32_t>(candidateNamesSeen.size());
                const size_t possibleComparisonHits = std::min(samples.size(),
                                                               static_cast<size_t>(candidate.comparisonHits) +
                                                                   candidate.comparisonUnknown);
                if (possibleComparisonHits < minimumAssociatedSamples)
                {
                    report.evidence.push_back("UObject::Name/FName tuple rejected by necessary final association coverage; name_offset=" +
                                              std::to_string(nameCandidate.offset) + " fname_size=" +
                                              std::to_string(candidate.size) + " case_preserving=" +
                                              std::to_string(candidate.casePreserving) + " outline_number=" +
                                              std::to_string(candidate.outlineNumber) + " comparison_hits=" +
                                              std::to_string(candidate.comparisonHits) + " unique_names=" +
                                              std::to_string(candidate.uniqueNames) + " comparison_unknown=" +
                                              std::to_string(candidate.comparisonUnknown) + " possible_comparison_hits=" +
                                              std::to_string(possibleComparisonHits) + " unreadable_samples=" +
                                              std::to_string(candidate.unknownSamples) + " display_index=" +
                                              std::to_string(candidate.Schema().displayIndex) + " display_hits=" +
                                              std::to_string(candidate.displayHits) + " display_consistent=" +
                                              std::to_string(candidate.displayConsistentHits) + " display_mismatch=" +
                                              std::to_string(candidate.displayMismatchHits) + " display_none=" +
                                              std::to_string(candidate.displayNoneHits) + " number_offset=" +
                                              std::to_string(candidate.Schema().number) + " number_readable=" +
                                              std::to_string(candidate.numberReadable) + " number_index_matches=" +
                                              std::to_string(candidate.numberIndexHits) + " outlined_number_hits=" +
                                              std::to_string(candidate.outlinedNumberHits) + " required=" +
                                              std::to_string(minimumAssociatedSamples));
                    continue;
                }
                std::string fnameRejectReasons;
                const auto addFNameRejectReason = [&](std::string_view reason)
                {
                    if (!fnameRejectReasons.empty())
                        fnameRejectReasons += ",";
                    fnameRejectReasons += reason;
                };
                if (candidate.casePreserving &&
                    (candidate.displayMismatchHits != 0 || candidate.displayNoneHits != 0 ||
                     (!hasPositiveDisplayEvidence(candidate) && candidate.unknownSamples == 0)))
                    addFNameRejectReason("display-evidence");
                if (candidate.numberIndexHits * 2 > static_cast<int32_t>(samples.size()))
                    addFNameRejectReason("number-aliases-index");
                if (possibleComparisonHits >= 8 &&
                    static_cast<size_t>(candidate.nameIndexAliasHits) * 10 >= possibleComparisonHits * 9)
                    addFNameRejectReason("comparison-aliases-index");
                if (candidate.outlineNumber &&
                    static_cast<size_t>(candidate.outlinedNumberHits) + candidate.unknownSamples < 2)
                    addFNameRejectReason("outlined-number-evidence");
                if (possibleComparisonHits < 8)
                    addFNameRejectReason("comparison-coverage-below-eight");
                if (static_cast<size_t>(candidate.uniqueNames) + candidate.comparisonUnknown < 8)
                    addFNameRejectReason("unique-name-diversity-below-eight");
                if (static_cast<size_t>(candidate.knownNameHits) + candidate.comparisonUnknown < 1)
                    addFNameRejectReason("known-name-anchor");
                if (!fnameRejectReasons.empty())
                {
                    report.evidence.push_back("UObject::Name/FName tuple rejected by FName semantic gates; name_offset=" +
                                              std::to_string(nameCandidate.offset) + " fname_size=" +
                                              std::to_string(candidate.size) + " case_preserving=" +
                                              std::to_string(candidate.casePreserving) + " outline_number=" +
                                              std::to_string(candidate.outlineNumber) + " comparison_hits=" +
                                              std::to_string(candidate.comparisonHits) + " unique_names=" +
                                              std::to_string(candidate.uniqueNames) + " display_hits=" +
                                              std::to_string(candidate.displayHits) + " display_consistent=" +
                                              std::to_string(candidate.displayConsistentHits) + " display_mismatch=" +
                                              std::to_string(candidate.displayMismatchHits) + " number_readable=" +
                                              std::to_string(candidate.numberReadable) + " number_index_matches=" +
                                              std::to_string(candidate.numberIndexHits) + " outlined_number_hits=" +
                                              std::to_string(candidate.outlinedNumberHits) + " reject=" + fnameRejectReasons);
                    continue;
                }
                if (candidate.unknownSamples != 0 || candidate.comparisonUnknown != 0)
                {
                    unresolvedCandidate("Name/FName", nameCandidate.offset, candidate.comparisonHits,
                                        candidate.unknownSamples);
                    continue;
                }
                ++semanticNameFNameCandidates;

                const auto overlapsCandidate = [](int32_t left, int32_t leftSize, int32_t right, int32_t rightSize)
                {
                    return left < right + rightSize && right < left + leftSize;
                };
                struct IndexEvidence
                {
                    int32_t offset;
                    size_t matches;
                    size_t unknown;
                };
                std::vector<IndexEvidence> indexOffsets;
                for (int32_t indexOffset = pointerSize; indexOffset <= 0x80; indexOffset += 4)
                {
                    if (overlapsCandidate(indexOffset, static_cast<int32_t>(sizeof(int32_t)),
                                          nameCandidate.offset, candidate.size))
                        continue;
                    size_t matches = 0;
                    size_t unknown = 0;
                    for (const auto &[objectIndex, object] : samples)
                    {
                        CandidateReadSample readSample(memory_, unknown);
                        if (++jointCandidateChecks > kMaxJointCandidateChecks)
                        {
                            report.budgetExhausted = true;
                            report.searchComplete = false;
                            report.evidenceComplete = false;
                            report.failures.push_back("UObject joint candidate search reached its bounded sample-check limit");
                            return false;
                        }
                        const auto address = Add(object, indexOffset);
                        int32_t value = -1;
                        if (address && memory_.Read(*address, value))
                        {
                            value = binding_.decode.objectIndex(value, *address);
                            if (value >= 0 && value < bootstrap_->objects->Count() &&
                                bootstrap_->objects->ReadObject(value).address == object)
                                ++matches;
                        }
                        (void)objectIndex;
                    }
                    if (matches + unknown >= minimumAssociatedSamples)
                    {
                        indexOffsets.push_back({indexOffset, matches, unknown});
                        ++indexCandidateOffsets;
                    }
                }

                for (const auto &[indexOffset, indexMatches, indexUnknown] : indexOffsets)
                {
                    const auto storedObjectAt = [&](uintptr_t object)
                    {
                        const auto address = Add(object, indexOffset);
                        int32_t value = -1;
                        if (!address || !memory_.Read(*address, value))
                            return false;
                        value = binding_.decode.objectIndex(value, *address);
                        return value >= 0 && value < bootstrap_->objects->Count() &&
                               bootstrap_->objects->ReadObject(value).address == object;
                    };
                    for (int32_t classOffset = pointerSize; classOffset <= 0x70; classOffset += 4)
                    {
                        if (overlapsCandidate(classOffset, pointerSize, nameCandidate.offset, candidate.size) ||
                            overlapsCandidate(classOffset, pointerSize, indexOffset, static_cast<int32_t>(sizeof(int32_t))))
                            continue;
                        UObjectHeaderCandidate tuple;
                        tuple.name = nameCandidate;
                        tuple.fname = candidate;
                        tuple.internalIndex = indexOffset;
                        tuple.classPointer = classOffset;
                        tuple.indexMatches = indexMatches;
                        size_t classUnknown = 0;
                        std::unordered_set<std::string> classNames;
                        for (const auto &[objectIndex, object] : samples)
                        {
                            CandidateReadSample readSample(memory_, classUnknown);
                            if (++jointCandidateChecks > kMaxJointCandidateChecks)
                            {
                                report.budgetExhausted = true;
                                report.searchComplete = false;
                                report.evidenceComplete = false;
                                report.failures.push_back("UObject joint candidate search reached its bounded sample-check limit");
                                return false;
                            }
                            const auto classAddress = Add(object, classOffset);
                            uintptr_t rawClass = 0;
                            if (!classAddress || !memory_.Read(*classAddress, rawClass))
                                continue;
                            const uintptr_t classObject = binding_.decode.objectClass(rawClass, *classAddress);
                            if (!IsReadablePointer(memory_, classObject))
                                continue;
                            const auto classNameAddress = Add(classObject, nameCandidate.offset);
                            const auto className = classNameAddress ? candidateNames.ReadFName(*classNameAddress) : std::nullopt;
                            if (!className || className->empty() || !storedObjectAt(classObject))
                                continue;
                            const auto metaAddress = Add(classObject, classOffset);
                            uintptr_t rawMeta = 0;
                            if (!metaAddress || !memory_.Read(*metaAddress, rawMeta))
                                continue;
                            const uintptr_t metaClass = binding_.decode.objectClass(rawMeta, *metaAddress);
                            if (!IsReadablePointer(memory_, metaClass) || !storedObjectAt(metaClass))
                                continue;
                            const auto metaNameAddress = Add(metaClass, nameCandidate.offset);
                            if (!metaNameAddress ||
                                candidateNames.ReadFName(*metaNameAddress) != std::optional<std::string>("Class"))
                                continue;
                            ++tuple.classMatches;
                            ++tuple.metaClassMatches;
                            classNames.insert(*className);
                        }
                        tuple.uniqueClassNames = classNames.size();
                        if (tuple.classMatches > bestClassMatches ||
                            (tuple.classMatches == bestClassMatches && tuple.uniqueClassNames > bestClassUniqueNames))
                        {
                            bestClassOffset = classOffset;
                            bestClassMatches = tuple.classMatches;
                            bestClassUniqueNames = tuple.uniqueClassNames;
                        }
                        if (tuple.indexMatches + indexUnknown < minimumAssociatedSamples ||
                            tuple.classMatches + classUnknown < minimumAssociatedSamples ||
                            tuple.uniqueClassNames + classUnknown < 2)
                            continue;
                        ++classCandidatesPassed;
                        struct OuterEvidence
                        {
                            int32_t offset = -1;
                            size_t nonNull = 0;
                            size_t nulls = 0;
                            size_t unknown = 0;
                            size_t storeMatches = 0;
                            size_t classMatches = 0;
                            std::vector<UObjectHeaderCandidate::OuterSampleTrace> samples;
                        };
                        std::vector<OuterEvidence> validOuters;
                        constexpr size_t kMaxOuterSampleTrace = 12;
                        std::vector<size_t> outerTraceOrdinals;
                        const size_t outerTraceCount = std::min(kMaxOuterSampleTrace, samples.size());
                        if (outerTraceCount == 1)
                            outerTraceOrdinals.push_back(0);
                        else if (outerTraceCount > 1)
                        {
                            for (size_t traceIndex = 0; traceIndex < outerTraceCount; ++traceIndex)
                                outerTraceOrdinals.push_back(traceIndex * (samples.size() - 1) / (outerTraceCount - 1));
                        }
                        for (int32_t outerOffset = pointerSize; outerOffset <= 0x80;
                             outerOffset += pointerSize)
                        {
                            if (overlapsCandidate(outerOffset, pointerSize, nameCandidate.offset, candidate.size) ||
                                overlapsCandidate(outerOffset, pointerSize, indexOffset,
                                                  static_cast<int32_t>(sizeof(int32_t))) ||
                                overlapsCandidate(outerOffset, pointerSize, classOffset, pointerSize))
                                continue;
                            OuterEvidence outerEvidence;
                            outerEvidence.offset = outerOffset;
                            size_t sampleOrdinal = 0;
                            size_t traceOrdinal = 0;
                            for (const auto &[objectIndex, object] : samples)
                            {
                                CandidateReadSample readSample(memory_, outerEvidence.unknown);
                                const bool traceThisSample = traceOrdinal < outerTraceOrdinals.size() &&
                                                             sampleOrdinal == outerTraceOrdinals[traceOrdinal];
                                UObjectHeaderCandidate::OuterSampleTrace sampleTrace;
                                sampleTrace.index = objectIndex;
                                sampleTrace.object = object;
                                const auto saveSampleTrace = [&]()
                                {
                                    if (traceThisSample)
                                    {
                                        outerEvidence.samples.push_back(sampleTrace);
                                        ++traceOrdinal;
                                    }
                                    ++sampleOrdinal;
                                };
                                if (++jointCandidateChecks > kMaxJointCandidateChecks)
                                {
                                    report.budgetExhausted = true;
                                    report.searchComplete = false;
                                    report.evidenceComplete = false;
                                    report.failures.push_back("UObject joint candidate search reached its bounded sample-check limit");
                                    return false;
                                }
                                const auto address = Add(object, outerOffset);
                                uintptr_t rawOuter = 0;
                                if (!address || !memory_.Read(*address, rawOuter))
                                {
                                    saveSampleTrace();
                                    continue;
                                }
                                sampleTrace.rawOuter = rawOuter;
                                sampleTrace.outerRead = true;
                                const uintptr_t outer = binding_.decode.objectOuter(rawOuter, *address);
                                sampleTrace.outer = outer;
                                if (!outer)
                                {
                                    ++outerEvidence.nulls;
                                    saveSampleTrace();
                                    continue;
                                }
                                if (outer == object || !IsReadablePointer(memory_, outer))
                                {
                                    saveSampleTrace();
                                    continue;
                                }
                                const auto outerNameAddress = Add(outer, nameCandidate.offset);
                                if (!outerNameAddress || !candidateNames.ReadFName(*outerNameAddress))
                                {
                                    saveSampleTrace();
                                    continue;
                                }
                                sampleTrace.outerNameReadable = true;
                                ++outerEvidence.nonNull;
                                if (!storedObjectAt(outer))
                                {
                                    saveSampleTrace();
                                    continue;
                                }
                                sampleTrace.outerStored = true;
                                ++outerEvidence.storeMatches;
                                const auto outerClassAddress = Add(outer, classOffset);
                                uintptr_t rawOuterClass = 0;
                                if (!outerClassAddress || !memory_.Read(*outerClassAddress, rawOuterClass))
                                {
                                    saveSampleTrace();
                                    continue;
                                }
                                const uintptr_t outerClass = binding_.decode.objectClass(rawOuterClass, *outerClassAddress);
                                sampleTrace.outerClass = outerClass;
                                if (IsReadablePointer(memory_, outerClass) && storedObjectAt(outerClass))
                                {
                                    ++outerEvidence.classMatches;
                                    sampleTrace.outerClassStored = true;
                                }
                                saveSampleTrace();
                            }
                            if (outerEvidence.nonNull + outerEvidence.unknown >= 3 &&
                                (outerEvidence.storeMatches + outerEvidence.unknown) * 5 >= outerEvidence.nonNull * 4 &&
                                (outerEvidence.classMatches + outerEvidence.unknown) * 5 >= outerEvidence.storeMatches * 4)
                            {
                                validOuters.push_back(outerEvidence);
                                ++outerCandidatesPassed;
                            }
                            if (outerEvidence.classMatches > bestOuterClassMatches ||
                                (outerEvidence.classMatches == bestOuterClassMatches &&
                                 outerEvidence.storeMatches > bestOuterStoreMatches) ||
                                (outerEvidence.classMatches == bestOuterClassMatches &&
                                 outerEvidence.storeMatches == bestOuterStoreMatches &&
                                 outerEvidence.nonNull > bestOuterNonNull))
                            {
                                bestOuterOffset = outerOffset;
                                bestOuterNonNull = outerEvidence.nonNull;
                                bestOuterStoreMatches = outerEvidence.storeMatches;
                                bestOuterClassMatches = outerEvidence.classMatches;
                            }
                        }
                        if (validOuters.empty())
                            continue;
                        for (const OuterEvidence &outerEvidence : validOuters)
                        {
                            tuple.outer = outerEvidence.offset;
                            tuple.outerNonNull = outerEvidence.nonNull;
                            tuple.outerNulls = outerEvidence.nulls;
                            tuple.outerStoreMatches = outerEvidence.storeMatches;
                            tuple.outerClassMatches = outerEvidence.classMatches;
                            tuple.outerSampleTrace = outerEvidence.samples;
                            tuple.prefixReadUnknown = indexUnknown != 0 || classUnknown != 0 || outerEvidence.unknown != 0;
                            const auto overlapsTuple = [&](int32_t offset, int32_t size)
                            {
                                return overlapsCandidate(offset, size, nameCandidate.offset, candidate.size) ||
                                       overlapsCandidate(offset, size, indexOffset,
                                                         static_cast<int32_t>(sizeof(int32_t))) ||
                                       overlapsCandidate(offset, size, classOffset, pointerSize) ||
                                       overlapsCandidate(offset, size, outerEvidence.offset, pointerSize);
                            };
                            size_t defaultNamed = 0;
                            size_t objectNameHits = 0;
                            size_t objectNameUnknown = 0;
                            struct FlagObject
                            {
                                uintptr_t object;
                                bool isDefault;
                                bool nameUnknown;
                            };
                            std::vector<FlagObject> flagObjects;
                            for (const auto &[objectIndex, object] : samples)
                            {
                                const uint64_t failuresBefore = memory_.Stats().failures;
                                const auto objectNameAddress = Add(object, nameCandidate.offset);
                                const auto objectName = objectNameAddress
                                                            ? candidateNames.ReadFName(*objectNameAddress)
                                                            : std::nullopt;
                                objectNameHits += objectName.has_value();
                                const bool isDefault = objectName && objectName->rfind("Default__", 0) == 0;
                                const bool nameUnknown = !objectName && memory_.Stats().failures != failuresBefore;
                                objectNameUnknown += nameUnknown;
                                defaultNamed += isDefault;
                                flagObjects.push_back({object, isDefault, nameUnknown});
                                (void)objectIndex;
                            }
                            if (objectNameHits + objectNameUnknown < minimumAssociatedSamples)
                                continue;
                            struct FlagEvidence
                            {
                                int32_t offset = -1;
                                size_t tested = 0;
                                size_t hits = 0;
                                size_t defaultNamed = 0;
                                size_t defaultFlagged = 0;
                                size_t unknown = 0;
                            };
                            std::vector<FlagEvidence> validFlags;
                            for (int32_t flagOffset = pointerSize; flagOffset <= 0x40; flagOffset += 4)
                            {
                                if (overlapsTuple(flagOffset, static_cast<int32_t>(sizeof(int32_t))))
                                    continue;
                                size_t tested = 0;
                                size_t hits = 0;
                                size_t defaultTested = 0;
                                size_t defaultFlagged = 0;
                                size_t nonDefaultTested = 0;
                                size_t nonDefaultFlagged = 0;
                                size_t exactBootstrapFlags = 0;
                                size_t flagsUnknown = 0;
                                size_t defaultFlagContradictions = 0;
                                for (const auto &[object, isDefault, nameUnknown] : flagObjects)
                                {
                                    CandidateReadSample readSample(memory_, flagsUnknown);
                                    if (++jointCandidateChecks > kMaxJointCandidateChecks)
                                    {
                                        report.budgetExhausted = true;
                                        report.searchComplete = false;
                                        report.evidenceComplete = false;
                                        report.failures.push_back("UObject joint candidate search reached its bounded sample-check limit");
                                        return false;
                                    }
                                    const auto address = Add(object, flagOffset);
                                    int32_t rawFlags = 0;
                                    if (!address || !memory_.Read(*address, rawFlags))
                                        continue;
                                    ++tested;
                                    const uint32_t flags = static_cast<uint32_t>(binding_.decode.objectFlags(rawFlags, *address));
                                    if ((flags & 0xFFFF0000u) == 0 && (flags & 1u) != 0)
                                        ++hits;
                                    if (flags == 0x43u)
                                        ++exactBootstrapFlags;
                                    if (nameUnknown)
                                        continue;
                                    if (isDefault)
                                    {
                                        ++defaultTested;
                                        defaultFlagged += (flags & 0x10u) != 0;
                                        defaultFlagContradictions += (flags & 0x10u) == 0;
                                    }
                                    else
                                    {
                                        ++nonDefaultTested;
                                        nonDefaultFlagged += (flags & 0x10u) != 0;
                                    }
                                }
                                const size_t unknownFlagsOrName = flagsUnknown + objectNameUnknown;
                                const bool cdoPossible = defaultFlagContradictions == 0 &&
                                                         (defaultNamed > 0
                                                              ? nonDefaultFlagged * 4 <= nonDefaultTested + unknownFlagsOrName
                                                              : objectNameUnknown != 0 || exactBootstrapFlags + flagsUnknown >= 3);
                                if (hits > bestFlagsHits || (hits == bestFlagsHits && tested > bestFlagsTested))
                                {
                                    bestFlagsOffset = flagOffset;
                                    bestFlagsTested = tested;
                                    bestFlagsHits = hits;
                                    bestFlagsDefaultTested = defaultTested;
                                    bestFlagsDefaultFlagged = defaultFlagged;
                                }
                                if (tested + flagsUnknown >= minimumAssociatedSamples && hits + flagsUnknown >= 3 && cdoPossible)
                                {
                                    validFlags.push_back({flagOffset, tested, hits, defaultTested, defaultFlagged,
                                                          unknownFlagsOrName});
                                    ++flagsCandidatesPassed;
                                }
                            }
                            for (const FlagEvidence &flagEvidence : validFlags)
                            {
                                tuple.flags = flagEvidence.offset;
                                tuple.flagsTested = flagEvidence.tested;
                                tuple.flagMatches = flagEvidence.hits;
                                tuple.defaultNamed = defaultNamed;
                                tuple.flagsDefaultTested = flagEvidence.defaultNamed;
                                tuple.flagsDefaultFlagged = flagEvidence.defaultFlagged;
                                size_t jointValid = 0;
                                size_t jointDefaultNamed = 0;
                                size_t jointDefaultTested = 0;
                                size_t jointDefaultFlagged = 0;
                                size_t jointNonDefaultTested = 0;
                                size_t jointNonDefaultFlagged = 0;
                                size_t jointExactBootstrapFlags = 0;
                                size_t jointUnknown = 0;
                                std::unordered_set<std::string> jointNames;
                                std::unordered_set<std::string> jointClassNames;
                                constexpr size_t kMaxJointSampleTrace = 16;
                                std::vector<size_t> jointTraceOrdinals;
                                const size_t jointTraceCount = std::min(kMaxJointSampleTrace, samples.size());
                                if (jointTraceCount == 1)
                                    jointTraceOrdinals.push_back(0);
                                else if (jointTraceCount > 1)
                                {
                                    for (size_t traceIndex = 0; traceIndex < jointTraceCount; ++traceIndex)
                                        jointTraceOrdinals.push_back(traceIndex * (samples.size() - 1) /
                                                                     (jointTraceCount - 1));
                                }
                                size_t jointSampleOrdinal = 0;
                                size_t jointTraceOrdinal = 0;
                                tuple.jointSampleTrace.clear();
                                for (const auto &[objectIndex, object] : samples)
                                {
                                    CandidateReadSample readSample(memory_, jointUnknown);
                                    const bool traceThisSample = jointTraceOrdinal < jointTraceOrdinals.size() &&
                                                                 jointSampleOrdinal == jointTraceOrdinals[jointTraceOrdinal];
                                    UObjectHeaderCandidate::JointSampleTrace sampleTrace;
                                    sampleTrace.index = objectIndex;
                                    sampleTrace.object = object;
                                    sampleTrace.outcome = "name";
                                    const auto saveJointSampleTrace = [&](std::string_view outcome)
                                    {
                                        if (traceThisSample)
                                        {
                                            sampleTrace.outcome = std::string(outcome);
                                            tuple.jointSampleTrace.push_back(sampleTrace);
                                            ++jointTraceOrdinal;
                                        }
                                        ++jointSampleOrdinal;
                                    };
                                    if (++jointCandidateChecks > kMaxJointCandidateChecks)
                                    {
                                        report.budgetExhausted = true;
                                        report.searchComplete = false;
                                        report.evidenceComplete = false;
                                        report.failures.push_back("UObject joint candidate search reached its bounded sample-check limit");
                                        return false;
                                    }
                                    const auto objectNameAddress = Add(object, nameCandidate.offset);
                                    const auto objectName = objectNameAddress
                                                                ? candidateNames.ReadFName(*objectNameAddress)
                                                                : std::nullopt;
                                    if (!objectName || objectName->empty())
                                    {
                                        saveJointSampleTrace("name-unreadable");
                                        continue;
                                    }
                                    sampleTrace.objectName = objectName->substr(0, 48);
                                    const bool isDefault = objectName->rfind("Default__", 0) == 0;
                                    jointDefaultNamed += isDefault;

                                    const auto flagsAddress = Add(object, flagEvidence.offset);
                                    int32_t rawFlags = 0;
                                    if (!flagsAddress || !memory_.Read(*flagsAddress, rawFlags))
                                    {
                                        saveJointSampleTrace("flags-unreadable");
                                        continue;
                                    }
                                    sampleTrace.flagsRead = true;
                                    const uint32_t flags = static_cast<uint32_t>(binding_.decode.objectFlags(rawFlags, *flagsAddress));
                                    sampleTrace.flags = flags;
                                    if ((flags & 0xFFFF0000u) != 0 || (flags & 1u) == 0)
                                    {
                                        saveJointSampleTrace("flags-invalid");
                                        continue;
                                    }
                                    sampleTrace.flagsValid = true;
                                    jointExactBootstrapFlags += flags == 0x43u;
                                    if (isDefault)
                                    {
                                        ++jointDefaultTested;
                                        jointDefaultFlagged += (flags & 0x10u) != 0;
                                        if ((flags & 0x10u) == 0)
                                        {
                                            saveJointSampleTrace("default-flag-missing");
                                            continue;
                                        }
                                    }
                                    else
                                    {
                                        ++jointNonDefaultTested;
                                        jointNonDefaultFlagged += (flags & 0x10u) != 0;
                                    }

                                    if (!storedObjectAt(object))
                                    {
                                        saveJointSampleTrace("object-index-store-mismatch");
                                        continue;
                                    }
                                    sampleTrace.objectStored = true;
                                    const auto classAddress = Add(object, classOffset);
                                    uintptr_t rawClass = 0;
                                    if (!classAddress || !memory_.Read(*classAddress, rawClass))
                                    {
                                        saveJointSampleTrace("class-unreadable");
                                        continue;
                                    }
                                    const uintptr_t classObject = binding_.decode.objectClass(rawClass, *classAddress);
                                    sampleTrace.classObject = classObject;
                                    if (!IsReadablePointer(memory_, classObject))
                                    {
                                        saveJointSampleTrace("class-pointer-invalid");
                                        continue;
                                    }
                                    if (!storedObjectAt(classObject))
                                    {
                                        saveJointSampleTrace("class-not-in-store");
                                        continue;
                                    }
                                    sampleTrace.classStored = true;
                                    const auto classNameAddress = Add(classObject, nameCandidate.offset);
                                    const auto className = classNameAddress
                                                               ? candidateNames.ReadFName(*classNameAddress)
                                                               : std::nullopt;
                                    if (!className || className->empty())
                                    {
                                        saveJointSampleTrace("class-name-unreadable");
                                        continue;
                                    }
                                    sampleTrace.className = className->substr(0, 48);
                                    const auto metaAddress = Add(classObject, classOffset);
                                    uintptr_t rawMeta = 0;
                                    if (!metaAddress || !memory_.Read(*metaAddress, rawMeta))
                                    {
                                        saveJointSampleTrace("metaclass-unreadable");
                                        continue;
                                    }
                                    const uintptr_t metaClass = binding_.decode.objectClass(rawMeta, *metaAddress);
                                    sampleTrace.metaClass = metaClass;
                                    if (!IsReadablePointer(memory_, metaClass))
                                    {
                                        saveJointSampleTrace("metaclass-pointer-invalid");
                                        continue;
                                    }
                                    if (!storedObjectAt(metaClass))
                                    {
                                        saveJointSampleTrace("metaclass-not-in-store");
                                        continue;
                                    }
                                    sampleTrace.metaStored = true;
                                    const auto metaNameAddress = Add(metaClass, nameCandidate.offset);
                                    if (!metaNameAddress)
                                    {
                                        saveJointSampleTrace("metaclass-name-address-invalid");
                                        continue;
                                    }
                                    const auto metaName = candidateNames.ReadFName(*metaNameAddress);
                                    if (!metaName || *metaName != "Class")
                                    {
                                        saveJointSampleTrace("metaclass-name-not-Class");
                                        continue;
                                    }
                                    sampleTrace.metaNameIsClass = true;

                                    const auto outerAddress = Add(object, outerEvidence.offset);
                                    uintptr_t rawOuter = 0;
                                    if (!outerAddress || !memory_.Read(*outerAddress, rawOuter))
                                    {
                                        saveJointSampleTrace("outer-unreadable");
                                        continue;
                                    }
                                    sampleTrace.rawOuter = rawOuter;
                                    const uintptr_t outer = binding_.decode.objectOuter(rawOuter, *outerAddress);
                                    sampleTrace.outer = outer;
                                    if (outer != 0)
                                    {
                                        if (outer == object || !IsReadablePointer(memory_, outer))
                                        {
                                            saveJointSampleTrace("outer-pointer-invalid");
                                            continue;
                                        }
                                        if (!storedObjectAt(outer))
                                        {
                                            saveJointSampleTrace("outer-not-in-store");
                                            continue;
                                        }
                                        sampleTrace.outerStored = true;
                                        const auto outerNameAddress = Add(outer, nameCandidate.offset);
                                        if (!outerNameAddress)
                                        {
                                            saveJointSampleTrace("outer-name-address-invalid");
                                            continue;
                                        }
                                        const auto outerName = candidateNames.ReadFName(*outerNameAddress);
                                        if (!outerName)
                                        {
                                            saveJointSampleTrace("outer-name-unreadable");
                                            continue;
                                        }
                                        sampleTrace.outerNameReadable = true;
                                        const auto outerClassAddress = Add(outer, classOffset);
                                        uintptr_t rawOuterClass = 0;
                                        if (!outerClassAddress || !memory_.Read(*outerClassAddress, rawOuterClass))
                                        {
                                            saveJointSampleTrace("outer-class-unreadable");
                                            continue;
                                        }
                                        const uintptr_t outerClass = binding_.decode.objectClass(rawOuterClass, *outerClassAddress);
                                        sampleTrace.outerClass = outerClass;
                                        if (!IsReadablePointer(memory_, outerClass))
                                        {
                                            saveJointSampleTrace("outer-class-pointer-invalid");
                                            continue;
                                        }
                                        if (!storedObjectAt(outerClass))
                                        {
                                            saveJointSampleTrace("outer-class-not-in-store");
                                            continue;
                                        }
                                        sampleTrace.outerClassStored = true;
                                    }
                                    ++jointValid;
                                    jointNames.insert(*objectName);
                                    jointClassNames.insert(*className);
                                    saveJointSampleTrace("valid");
                                }
                                const bool jointFlagsValid = jointDefaultNamed > 0
                                                                 ? jointDefaultTested == jointDefaultNamed &&
                                                                       jointDefaultFlagged == jointDefaultTested &&
                                                                       (jointNonDefaultTested == 0 ||
                                                                        jointNonDefaultFlagged * 4 <= jointNonDefaultTested)
                                                                 : jointExactBootstrapFlags >= 3;
                                if (jointValid + jointUnknown < minimumAssociatedSamples ||
                                    jointNames.size() + jointUnknown < 3 ||
                                    jointClassNames.size() + jointUnknown < 2 ||
                                    (jointUnknown == 0 && !jointFlagsValid))
                                    continue;
                                EngineSchema candidateLayout = schema;
                                candidateLayout.fname = candidateSchema;
                                candidateLayout.features.casePreservingName = candidate.casePreserving;
                                candidateLayout.features.outlineNumberName = candidate.outlineNumber;
                                candidateLayout.features.fnameDisplayLayout = candidate.displayLayout;
                                candidateLayout.uobject.name = nameCandidate.offset;
                                candidateLayout.uobject.internalIndex = indexOffset;
                                candidateLayout.uobject.classPointer = classOffset;
                                candidateLayout.uobject.outer = outerEvidence.offset;
                                candidateLayout.uobject.flags = flagEvidence.offset;
                                UObjectOuterValidationOptions outerOptions;
                                outerOptions.objectClass = names_.objectClass;
                                outerOptions.classClass = names_.classClass;
                                const auto outerRelation = ValidateUObjectOuter(memory_, binding_, *bootstrap_->objects,
                                                                                candidateLayout, samples, outerOptions);
                                tuple.outerRelation = outerRelation.detail;
                                report.evidence.push_back("UObject Outer ownership candidate; name_offset=" +
                                                          std::to_string(nameCandidate.offset) + " index_offset=" +
                                                          std::to_string(indexOffset) + " class_offset=" +
                                                          std::to_string(classOffset) + " outer_offset=" +
                                                          std::to_string(outerEvidence.offset) + " " + outerRelation.detail);
                                if (outerRelation.generationChanged)
                                {
                                    report.addressSpaceChanged = true;
                                    report.evidenceComplete = false;
                                    report.searchComplete = false;
                                    report.failures.push_back("address-space generation changed during UObject Outer ownership validation");
                                    return false;
                                }
                                if (outerRelation.state == UObjectOuterValidationState::Contradicted)
                                {
                                    ++report.rejectedCandidates;
                                    continue;
                                }
                                if (outerRelation.state == UObjectOuterValidationState::Unresolved)
                                {
                                    report.budgetExhausted = report.budgetExhausted || outerRelation.budgetExhausted;
                                    unresolvedCandidate("Outer-ownership", outerEvidence.offset,
                                                        outerRelation.typePackageChains, outerRelation.unresolved);
                                    continue;
                                }
                                if (tuple.prefixReadUnknown || flagEvidence.unknown != 0 || jointUnknown != 0)
                                {
                                    unresolvedCandidate("complete-header", tuple.outer, jointValid,
                                                        jointUnknown + flagEvidence.unknown +
                                                            static_cast<size_t>(tuple.prefixReadUnknown));
                                    continue;
                                }
                                tuple.jointValidSamples = jointValid;
                                tuple.jointUniqueNames = jointNames.size();
                                tuple.jointUniqueClassNames = jointClassNames.size();
                                tuple.jointDefaultNamed = jointDefaultNamed;
                                tuple.jointDefaultTested = jointDefaultTested;
                                tuple.jointDefaultFlagged = jointDefaultFlagged;
                                tuple.jointNonDefaultTested = jointNonDefaultTested;
                                tuple.jointNonDefaultFlagged = jointNonDefaultFlagged;
                                tuple.jointExactBootstrapFlags = jointExactBootstrapFlags;
                                tuple.jointFlagsValid = jointFlagsValid;
                                std::vector<std::string> jointClassNameList(jointClassNames.begin(),
                                                                            jointClassNames.end());
                                std::sort(jointClassNameList.begin(), jointClassNameList.end());
                                tuple.jointClassNameExamples.clear();
                                for (const std::string &className : jointClassNameList)
                                {
                                    if (tuple.jointClassNameExamples.size() >= 8)
                                        break;
                                    tuple.jointClassNameExamples.push_back(className);
                                }
                                const bool duplicate = std::any_of(uobjectHeaderCandidates.begin(), uobjectHeaderCandidates.end(),
                                                                   [&](const UObjectHeaderCandidate &existing)
                                                                   {
                                                                       return existing.name.offset == tuple.name.offset &&
                                                                              existing.fname.PhysicalLayout() == tuple.fname.PhysicalLayout() &&
                                                                              existing.fname.casePreserving == tuple.fname.casePreserving &&
                                                                              existing.fname.outlineNumber == tuple.fname.outlineNumber &&
                                                                              existing.fname.displayLayout == tuple.fname.displayLayout &&
                                                                              existing.internalIndex == tuple.internalIndex &&
                                                                              existing.classPointer == tuple.classPointer &&
                                                                              existing.outer == tuple.outer && existing.flags == tuple.flags;
                                                                   });
                                if (!duplicate)
                                {
                                    uobjectHeaderCandidates.push_back(tuple);
                                    ++completeTuplesFound;
                                }
                                if (uobjectHeaderCandidates.size() >= 2)
                                {
                                    report.ambiguous = true;
                                    report.failures.push_back("multiple complete UObject Name/FName/Index/Class/Outer/Flags tuples remain; checks=" +
                                                              std::to_string(jointCandidateChecks) +
                                                              " samples=" + std::to_string(samples.size()) +
                                                              " candidate0={" + describeHeaderCandidate(uobjectHeaderCandidates[0]) +
                                                              "} candidate1={" + describeHeaderCandidate(uobjectHeaderCandidates[1]) + "}");
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
        }
        report.unresolvedReadCandidates += unresolvedReadCandidates;
        if (unresolvedReadCandidates != 0)
        {
            report.evidenceComplete = false;
            report.searchComplete = false;
            report.failures.push_back("UObject candidate search has potentially valid unreadable candidates; unresolved=" +
                                      std::to_string(unresolvedReadCandidates));
            return false;
        }
        if (uobjectHeaderCandidates.empty())
        {
            report.failures.push_back("UObject::Name and FName physical candidates have no combined semantic solution; name_offsets=" +
                                      std::to_string(nameOffsetCandidates.size()) +
                                      " fname_layout_seeds=" + std::to_string(layoutSeeds.size()) +
                                      " semantic_name_fname_candidates=" + std::to_string(semanticNameFNameCandidates) +
                                      " index_candidate_offsets=" + std::to_string(indexCandidateOffsets) +
                                      " class_candidates_passed=" + std::to_string(classCandidatesPassed) +
                                      " outer_candidates_passed=" + std::to_string(outerCandidatesPassed) +
                                      " flags_candidates_passed=" + std::to_string(flagsCandidatesPassed) +
                                      " complete_tuples=" + std::to_string(completeTuplesFound) +
                                      " best_class=" + std::to_string(bestClassOffset) + "/" +
                                      std::to_string(bestClassMatches) + "/" + std::to_string(bestClassUniqueNames) +
                                      " best_outer=" + std::to_string(bestOuterOffset) + "/" +
                                      std::to_string(bestOuterNonNull) + "/" + std::to_string(bestOuterStoreMatches) +
                                      "/" + std::to_string(bestOuterClassMatches) +
                                      " best_flags=" + std::to_string(bestFlagsOffset) + "/" +
                                      std::to_string(bestFlagsHits) + "/" + std::to_string(bestFlagsTested) +
                                      "/" + std::to_string(bestFlagsDefaultTested) + "/" +
                                      std::to_string(bestFlagsDefaultFlagged) +
                                      " joint_candidate_checks=" + std::to_string(jointCandidateChecks));
            return false;
        }
        if (uobjectHeaderCandidates.size() != 1)
        {
            std::string candidates;
            for (const UObjectHeaderCandidate &candidate : uobjectHeaderCandidates)
            {
                if (!candidates.empty())
                    candidates += ",";
                candidates += std::to_string(candidate.name.offset) + "/" +
                              std::to_string(candidate.fname.size) + "/" +
                              std::to_string(candidate.fname.casePreserving) + "/" +
                              std::to_string(candidate.fname.outlineNumber) + "/" +
                              std::to_string(static_cast<int>(candidate.fname.displayLayout)) + "/" +
                              std::to_string(candidate.internalIndex) + "/" +
                              std::to_string(candidate.classPointer) + "/" +
                              std::to_string(candidate.outer) + "/" + std::to_string(candidate.flags) + "/" +
                              std::to_string(candidate.indexMatches) + "/" +
                              std::to_string(candidate.classMatches) + "/" +
                              std::to_string(candidate.outerStoreMatches) + "/" +
                              std::to_string(candidate.outerClassMatches) + "/" +
                              std::to_string(candidate.flagMatches) + "/" +
                              std::to_string(candidate.flagsTested) + "/" +
                              std::to_string(candidate.jointValidSamples) + "/" +
                              std::to_string(candidate.jointUniqueNames);
            }
            report.ambiguous = true;
            report.failures.push_back("UObject::Name/FName/Index/Class joint candidate tuple is ambiguous; candidates=" +
                                      candidates + " checks=" + std::to_string(jointCandidateChecks));
            return false;
        }
        const UObjectHeaderCandidate &selectedHeaderCandidate = uobjectHeaderCandidates.front();
        const NameOffsetCandidate &selectedNameOffset = selectedHeaderCandidate.name;
        const int32_t bestNameOffset = selectedNameOffset.offset;
        const FNameLayoutCandidate selectedFName = selectedHeaderCandidate.fname;
        schema.uobject.name = bestNameOffset;
        report.evidence.push_back("resolved unique complete UObject header tuple; name_offset=" +
                                  std::to_string(bestNameOffset) + " candidates=" +
                                  std::to_string(uobjectHeaderCandidates.size()) +
                                  " name_hits=" + std::to_string(selectedNameOffset.hits) +
                                  " unique_names=" + std::to_string(selectedNameOffset.uniqueHits) +
                                  " name_known_hits=" + std::to_string(selectedNameOffset.knownHits) +
                                  " index_offset=" + std::to_string(selectedHeaderCandidate.internalIndex) +
                                  " class_offset=" + std::to_string(selectedHeaderCandidate.classPointer) +
                                  " outer_offset=" + std::to_string(selectedHeaderCandidate.outer) +
                                  " flags_offset=" + std::to_string(selectedHeaderCandidate.flags) +
                                  " index_matches=" + std::to_string(selectedHeaderCandidate.indexMatches) +
                                  " class_matches=" + std::to_string(selectedHeaderCandidate.classMatches) +
                                  " meta_class_matches=" + std::to_string(selectedHeaderCandidate.metaClassMatches) +
                                  " outer_store_matches=" + std::to_string(selectedHeaderCandidate.outerStoreMatches) +
                                  " outer_class_matches=" + std::to_string(selectedHeaderCandidate.outerClassMatches) +
                                  " flags_hits=" + std::to_string(selectedHeaderCandidate.flagMatches) +
                                  " flags_tested=" + std::to_string(selectedHeaderCandidate.flagsTested) +
                                  " joint_valid_samples=" + std::to_string(selectedHeaderCandidate.jointValidSamples) +
                                  " joint_unique_names=" + std::to_string(selectedHeaderCandidate.jointUniqueNames) +
                                  " joint_candidate_checks=" + std::to_string(jointCandidateChecks));
        for (const std::string &sample : selectedNameOffset.samples)
            report.evidence.push_back("UObject::Name sample: " + sample);
        schema.features.casePreservingName = selectedFName.casePreserving;
        schema.features.outlineNumberName = selectedFName.outlineNumber;
        schema.features.fnameDisplayLayout = selectedFName.displayLayout;
        schema.fname = selectedFName.Schema();
        schema.uobject.internalIndex = selectedHeaderCandidate.internalIndex;
        schema.uobject.classPointer = selectedHeaderCandidate.classPointer;
        schema.uobject.outer = selectedHeaderCandidate.outer;
        schema.uobject.flags = selectedHeaderCandidate.flags;
        RequiredUObjectReads requiredReads(memory_, report);
        const NameStoreReader names(memory_, binding_.nameRoot.address, binding_.names, binding_.decode,
                                    schema.fname, schema.features);
        report.evidence.push_back("resolved FName layout; size=" + std::to_string(schema.fname.size) +
                                  " case_preserving=" + std::to_string(schema.features.casePreservingName) +
                                  " outline_number=" + std::to_string(schema.features.outlineNumberName) +
                                  " display_layout=" +
                                  std::to_string(static_cast<int>(schema.features.fnameDisplayLayout)) +
                                  " comparison_hits=" + std::to_string(selectedFName.comparisonHits) +
                                  " name_index_aliases=" + std::to_string(selectedFName.nameIndexAliasHits) +
                                  " display_hits=" + std::to_string(selectedFName.displayHits) +
                                  " display_consistent=" + std::to_string(selectedFName.displayConsistentHits) +
                                  " display_mismatch=" + std::to_string(selectedFName.displayMismatchHits) +
                                  " display_none=" + std::to_string(selectedFName.displayNoneHits) +
                                  " display_unicode_unresolved=" + std::to_string(selectedFName.displayUnicodeUnresolved) +
                                  " number_readable=" + std::to_string(selectedFName.numberReadable) +
                                  " nonzero_number_values=" + std::to_string(selectedFName.nonZeroNumberHits) +
                                  " number_index_matches=" + std::to_string(selectedFName.numberIndexHits) +
                                  " outlined_number_hits=" + std::to_string(selectedFName.outlinedNumberHits) +
                                  " matching_outlined_display_numbers=" +
                                  std::to_string(selectedFName.matchingOutlinedDisplayNumbers) +
                                  " unique_names=" + std::to_string(selectedFName.uniqueNames) +
                                  " source=" + std::string(hasUObjectHint ? "runtime-verified-hint-observed" : "runtime-candidate"));

        addKnownField(schema.uobject.name, schema.fname.size);
        const size_t sampledStoreCount = samples.size();
        std::vector<int32_t> indexCandidates;
        for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x80; offset += 4)
        {
            if (offset != selectedHeaderCandidate.internalIndex)
                continue;
            if (overlapsKnownField(offset, static_cast<int32_t>(sizeof(int32_t))))
                continue;
            size_t matches = 0;
            for (const auto &[index, object] : samples)
            {
                const auto address = Add(object, offset);
                if (!address)
                    continue;
                int32_t value = 0;
                if (memory_.Read(*address, value))
                {
                    value = binding_.decode.objectIndex(value, *address);
                    if (value >= 0 && value < bootstrap_->objects->Count() &&
                        bootstrap_->objects->ReadObject(value).address == object)
                        ++matches;
                }
            }
            if (matches >= 5 && matches * 5 >= samples.size() * 4 && sampledStoreCount >= 2)
                indexCandidates.push_back(offset);
        }
        if (indexCandidates.empty())
        {
            report.failures.push_back("UObject::InternalIndex was not resolved");
            return false;
        }
        struct ClassCandidate
        {
            int32_t indexOffset = -1;
            int32_t offset = -1;
            size_t validSamples = 0;
            size_t uniqueClassNames = 0;
            size_t storeTargets = 0;
            size_t metaClassTargets = 0;
        };
        std::vector<ClassCandidate> classCandidates;
        for (const int32_t indexOffset : indexCandidates)
        {
            if (indexOffset != selectedHeaderCandidate.internalIndex)
                continue;
            const auto storedObject = [&](uintptr_t object) -> bool
            {
                const auto indexAddress = Add(object, indexOffset);
                if (!indexAddress)
                    return false;
                int32_t storedIndex = -1;
                if (!memory_.Read(*indexAddress, storedIndex))
                    return false;
                storedIndex = binding_.decode.objectIndex(storedIndex, *indexAddress);
                if (storedIndex < 0 || storedIndex >= bootstrap_->objects->Count())
                    return false;
                return bootstrap_->objects->ReadObject(storedIndex).address == object;
            };
            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x70; offset += 4)
            {
                if (offset != selectedHeaderCandidate.classPointer)
                    continue;
                if (overlapsKnownField(offset, static_cast<int32_t>(sizeof(uintptr_t))) ||
                    (offset < indexOffset + static_cast<int32_t>(sizeof(int32_t)) &&
                     indexOffset < offset + static_cast<int32_t>(sizeof(uintptr_t))))
                    continue;
                ClassCandidate candidate;
                candidate.indexOffset = indexOffset;
                candidate.offset = offset;
                std::unordered_set<std::string> classNames;
                for (const auto &[index, object] : samples)
                {
                    (void)index;
                    const auto address = Add(object, offset);
                    uintptr_t rawClassAddress = 0;
                    if (!address || !memory_.Read(*address, rawClassAddress))
                        continue;
                    const uintptr_t classAddress = binding_.decode.objectClass(rawClassAddress, *address);
                    if (!IsReadablePointer(memory_, classAddress))
                        continue;
                    const auto classNameAddress = Add(classAddress, bestNameOffset);
                    if (!classNameAddress)
                        continue;
                    const auto className = names.ReadFName(*classNameAddress);
                    if (!className || className->empty() || !storedObject(classAddress))
                        continue;
                    ++candidate.storeTargets;
                    const auto metaClassAddress = Add(classAddress, offset);
                    uintptr_t rawMetaClass = 0;
                    if (!metaClassAddress || !memory_.Read(*metaClassAddress, rawMetaClass))
                        continue;
                    const uintptr_t metaClass = binding_.decode.objectClass(rawMetaClass, *metaClassAddress);
                    if (!IsReadablePointer(memory_, metaClass) || !storedObject(metaClass))
                        continue;
                    const auto metaNameAddress = Add(metaClass, bestNameOffset);
                    if (!metaNameAddress)
                        continue;
                    if (names.ReadFName(*metaNameAddress) != std::optional<std::string>("Class"))
                        continue;
                    ++candidate.metaClassTargets;
                    ++candidate.validSamples;
                    classNames.insert(*className);
                }
                candidate.uniqueClassNames = classNames.size();
                if (candidate.validSamples >= 5 && candidate.validSamples * 5 >= samples.size() * 4 &&
                    candidate.uniqueClassNames >= 2)
                    classCandidates.push_back(candidate);
            }
        }
        if (classCandidates.empty())
        {
            report.failures.push_back("UObject::InternalIndex/Class candidate pairs have no object-store and meta-class solution");
            return false;
        }
        if (classCandidates.size() != 1)
        {
            std::string offsets;
            for (const ClassCandidate &candidate : classCandidates)
            {
                if (!offsets.empty())
                    offsets += ",";
                offsets += std::to_string(candidate.indexOffset) + "/" + std::to_string(candidate.offset);
            }
            report.ambiguous = true;
            report.failures.push_back("UObject::InternalIndex/Class joint candidates are ambiguous; index/class offsets=" + offsets);
            return false;
        }
        schema.uobject.internalIndex = classCandidates.front().indexOffset;
        schema.uobject.classPointer = classCandidates.front().offset;
        addKnownField(schema.uobject.internalIndex, static_cast<int32_t>(sizeof(int32_t)));
        report.evidence.push_back("UObject::InternalIndex/Class unique joint candidate index_offset=" +
                                  std::to_string(schema.uobject.internalIndex) + " class_offset=" +
                                  std::to_string(schema.uobject.classPointer) +
                                  " valid_samples=" + std::to_string(classCandidates.front().validSamples) +
                                  " store_targets=" + std::to_string(classCandidates.front().storeTargets) +
                                  " meta_class_targets=" + std::to_string(classCandidates.front().metaClassTargets) +
                                  " distinct_class_names=" + std::to_string(classCandidates.front().uniqueClassNames));
        if (hasUObjectHint && uobjectHint->internalIndex != schema.uobject.internalIndex)
            report.evidence.push_back("UObject::InternalIndex hint disagrees with runtime joint candidates; hint=" +
                                      std::to_string(uobjectHint->internalIndex) + " runtime=" +
                                      std::to_string(schema.uobject.internalIndex));
        if (hasUObjectHint && uobjectHint->classPointer != schema.uobject.classPointer)
            report.evidence.push_back("UObject::Class hint disagrees with runtime samples; hint=" +
                                      std::to_string(uobjectHint->classPointer) + " runtime=" +
                                      std::to_string(schema.uobject.classPointer));

        if (schema.uobject.classPointer < 0)
        {
            report.failures.push_back("UObject::Class was not resolved");
            return false;
        }

        addKnownField(schema.uobject.classPointer, static_cast<int32_t>(sizeof(uintptr_t)));
        {
            // 枚举对象头窗口内的全部指针槽位
            // Outer 可能位于 Name 之前，位置不能由 Name 的宽度推出
            std::vector<int32_t> sourceOuterOffsets;
            for (int32_t offset = pointerSize; offset <= 0x80; offset += pointerSize)
            {
                if (offset != selectedHeaderCandidate.outer)
                    continue;
                if (overlapsKnownField(offset, pointerSize))
                    continue;
                sourceOuterOffsets.push_back(offset);
            }
            const auto readObjectName = [&](uintptr_t object)
            {
                const auto address = Add(object, schema.uobject.name);
                return address ? names.ReadFName(*address) : std::nullopt;
            };
            // 按对象自身记录的序号回读，地址一致才说明它确实是存储中的这个对象
            const auto storedObject = [&](uintptr_t object) -> bool
            {
                const auto indexAddress = Add(object, schema.uobject.internalIndex);
                if (!indexAddress)
                    return false;
                int32_t storedIndex = 0;
                if (!memory_.Read(*indexAddress, storedIndex))
                    return false;
                storedIndex = binding_.decode.objectIndex(storedIndex, *indexAddress);
                if (storedIndex < 0 || storedIndex >= bootstrap_->objects->Count())
                    return false;
                return bootstrap_->objects->ReadObject(storedIndex).address == object;
            };
            const auto readClassPointer = [&](uintptr_t object) -> std::optional<uintptr_t>
            {
                const auto address = Add(object, schema.uobject.classPointer);
                if (!address)
                    return std::nullopt;
                uintptr_t raw = 0;
                if (!memory_.Read(*address, raw))
                    return std::nullopt;
                const uintptr_t value = binding_.decode.objectClass(raw, *address);
                return value != 0 ? std::optional<uintptr_t>(value) : std::nullopt;
            };
            struct OuterCandidateEvidence
            {
                int32_t offset = -1;
                size_t validObjects = 0;
                size_t sampleHits = 0;
                size_t nullHits = 0;
                size_t storeHits = 0;
                size_t classHits = 0;
            };
            std::vector<OuterCandidateEvidence> outerCandidates;
            const auto inspectOuterCandidate = [&](int32_t offset)
            {
                OuterCandidateEvidence candidate;
                candidate.offset = offset;
                for (const auto &[index, object] : samples)
                {
                    (void)index;
                    const auto address = Add(object, offset);
                    if (!address)
                        continue;
                    uintptr_t value = 0;
                    if (!memory_.Read(*address, value))
                        continue;
                    value = binding_.decode.objectOuter(value, *address);
                    if (value == 0)
                    {
                        ++candidate.nullHits;
                        continue;
                    }
                    if (value == object || !IsReadablePointer(memory_, value) || !readObjectName(value))
                        continue;
                    ++candidate.validObjects;
                    if (sampleObjects.contains(value))
                        ++candidate.sampleHits;
                    if (storedObject(value))
                    {
                        ++candidate.storeHits;
                        const auto targetClass = readClassPointer(value);
                        if (targetClass && storedObject(*targetClass))
                            ++candidate.classHits;
                    }
                }
                return candidate;
            };
            for (const int32_t offset : sourceOuterOffsets)
                outerCandidates.push_back(inspectOuterCandidate(offset));
            const auto betterOuterEvidence = [](const OuterCandidateEvidence &left, const OuterCandidateEvidence &right)
            {
                if (left.storeHits != right.storeHits)
                    return left.storeHits > right.storeHits;
                if (left.classHits != right.classHits)
                    return left.classHits > right.classHits;
                if (left.validObjects != right.validObjects)
                    return left.validObjects > right.validObjects;
                return left.sampleHits > right.sampleHits;
            };
            std::sort(outerCandidates.begin(), outerCandidates.end(), betterOuterEvidence);
            for (const auto &candidate : outerCandidates)
            {
                report.evidence.push_back("UObject::Outer source-layout candidate offset=" +
                                          std::to_string(candidate.offset) + " valid_objects=" +
                                          std::to_string(candidate.validObjects) + " sampled_objects=" +
                                          std::to_string(candidate.sampleHits) + " null_objects=" +
                                          std::to_string(candidate.nullHits) + " store_objects=" +
                                          std::to_string(candidate.storeHits) + " class_objects=" +
                                          std::to_string(candidate.classHits));
            }
            std::vector<OuterCandidateEvidence> semanticOuterCandidates;
            for (const OuterCandidateEvidence &candidate : outerCandidates)
            {
                if (candidate.validObjects < 3 || candidate.storeHits < 3 ||
                    candidate.storeHits * 5 < candidate.validObjects * 4 ||
                    candidate.classHits * 5 < candidate.storeHits * 4)
                    continue;
                semanticOuterCandidates.push_back(candidate);
            }
            if (semanticOuterCandidates.empty())
            {
                report.failures.push_back("UObject::Outer has no candidate with consistent object-store targets; offsets_scanned=" +
                                          std::to_string(sourceOuterOffsets.size()));
                return false;
            }
            if (semanticOuterCandidates.size() != 1)
            {
                std::string offsets;
                for (const OuterCandidateEvidence &candidate : semanticOuterCandidates)
                {
                    if (!offsets.empty())
                        offsets += ",";
                    offsets += std::to_string(candidate.offset);
                }
                report.ambiguous = true;
                report.failures.push_back("UObject::Outer has multiple store-consistent candidates; offsets=" + offsets);
                return false;
            }
            const OuterCandidateEvidence &selectedOuter = semanticOuterCandidates.front();
            schema.uobject.outer = selectedOuter.offset;
            report.evidence.push_back("resolved UObject::Outer from unique store-consistent candidate offset=" +
                                      std::to_string(selectedOuter.offset) +
                                      " valid_objects=" + std::to_string(selectedOuter.validObjects) +
                                      " store_objects=" + std::to_string(selectedOuter.storeHits) +
                                      " class_objects=" + std::to_string(selectedOuter.classHits) +
                                      " before_name=" + std::to_string(selectedOuter.offset < schema.uobject.name));
            if (hasUObjectHint && uobjectHint->outer != schema.uobject.outer)
                report.evidence.push_back("UObject::Outer hint disagrees with runtime candidates; hint=" +
                                          std::to_string(uobjectHint->outer) + " runtime=" +
                                          std::to_string(schema.uobject.outer));
        }

        int32_t selectedFlagsOffset = -1;
        {
            // 先按 UClass 默认对象的命名约定收集约束：UClass::GetDefaultObjectName 生成的名字
            // 形如 Default__<Class>，因此名字带该前缀的对象必然带 RF_ClassDefaultObject
            // 这条关系来自引擎命名规则，与内存布局、进程地址均无关，可作为偏移的硬判据
            const auto readObjectName = [&](uintptr_t object)
            {
                const auto address = Add(object, schema.uobject.name);
                return address ? names.ReadFName(*address) : std::nullopt;
            };
            // 此处 class/outer/name/index 均已确定，把它们占据的区间纳入重叠检查
            addKnownField(schema.uobject.name, schema.fname.size);
            addKnownField(schema.uobject.classPointer, static_cast<int32_t>(sizeof(uintptr_t)));
            addKnownField(schema.uobject.outer, static_cast<int32_t>(sizeof(uintptr_t)));
            addKnownField(schema.uobject.internalIndex, static_cast<int32_t>(sizeof(int32_t)));
            struct FlagProbe
            {
                uintptr_t address = 0;
                bool defaultNamed = false;
            };
            std::vector<FlagProbe> probes;
            for (const auto &[index, object] : samples)
            {
                (void)index;
                FlagProbe probe;
                probe.address = object;
                const auto name = readObjectName(object);
                probe.defaultNamed = name.has_value() && name->rfind("Default__", 0) == 0;
                probes.push_back(probe);
            }
            size_t defaultNamedCount = 0;
            for (const FlagProbe &probe : probes)
                defaultNamedCount += probe.defaultNamed ? 1u : 0u;

            struct FlagsCandidate
            {
                int32_t offset = -1;
                size_t hits = 0;
                size_t tested = 0;
                // 名字带 Default__ 前缀的对象中，带 CDO 标志的数量
                size_t defaultSatisfied = 0;
                // 名字带 Default__ 前缀且可读的样本数（分母）
                size_t defaultTested = 0;
                // 名字不带该前缀却带 CDO 标志的数量（允许少量例外）
                size_t nonDefaultFlagged = 0;
                // 名字不带该前缀且可读的样本数（分母）
                size_t nonDefaultTested = 0;
                size_t exactBootstrapFlags = 0;
                // 候选字节区间是否与已解析字段重叠。重叠意味着同一段字节被判给两个字段
                bool overlapsKnown = false;
                bool consistent = false;
            };
            std::vector<FlagsCandidate> candidates;
            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x40; offset += 4)
            {
                if (offset != selectedHeaderCandidate.flags)
                    continue;
                FlagsCandidate candidate;
                candidate.offset = offset;
                for (const FlagProbe &probe : probes)
                {
                    const auto address = Add(probe.address, offset);
                    if (!address)
                        continue;
                    int32_t rawFlags = 0;
                    if (!memory_.Read(*address, rawFlags))
                        continue;
                    ++candidate.tested;
                    const uint32_t flags = static_cast<uint32_t>(binding_.decode.objectFlags(rawFlags, *address));
                    if ((flags & 0xFFFF0000u) == 0 && (flags & 0x1u) != 0)
                        ++candidate.hits;
                    if (flags == 0x43u)
                        ++candidate.exactBootstrapFlags;
                    const bool cdo = (flags & 0x10u) != 0;
                    if (probe.defaultNamed)
                    {
                        ++candidate.defaultTested;
                        if (cdo)
                            ++candidate.defaultSatisfied;
                    }
                    else
                    {
                        ++candidate.nonDefaultTested;
                        if (cdo)
                            ++candidate.nonDefaultFlagged;
                    }
                }
                candidate.overlapsKnown = overlapsKnownField(offset, static_cast<int32_t>(sizeof(int32_t)));
                const bool defaultsAllFlagged =
                    candidate.defaultTested > 0 && candidate.defaultSatisfied == candidate.defaultTested;
                const bool nonDefaultsRarelyFlagged =
                    candidate.nonDefaultTested == 0 ||
                    candidate.nonDefaultFlagged * 4 <= candidate.nonDefaultTested;
                candidate.consistent = !candidate.overlapsKnown && candidate.hits >= 3 &&
                                       candidate.tested * 5 >= probes.size() * 4 &&
                                       (defaultNamedCount > 0
                                            ? candidate.defaultTested == defaultNamedCount && defaultsAllFlagged &&
                                                  nonDefaultsRarelyFlagged
                                            : candidate.exactBootstrapFlags >= 3);
                candidates.push_back(candidate);
            }
            std::string detail;
            size_t detailed = 0;
            for (const FlagsCandidate &candidate : candidates)
            {
                if (detailed++ >= 8)
                    break;
                detail += " @" + std::to_string(candidate.offset) +
                          "=hits" + std::to_string(candidate.hits) +
                          "/tested" + std::to_string(candidate.tested) +
                          "/cdo_ok" + std::to_string(candidate.defaultSatisfied) +
                          "/nondef" + std::to_string(candidate.nonDefaultFlagged) +
                          (candidate.overlapsKnown ? "/overlap" : "/free") +
                          "/" + (candidate.consistent ? "ok" : "no");
            }
            std::vector<FlagsCandidate> consistentCandidates;
            for (const FlagsCandidate &candidate : candidates)
            {
                if (candidate.consistent)
                    consistentCandidates.push_back(candidate);
            }
            report.evidence.push_back("UObject::Flags candidate search: default_named=" +
                                      std::to_string(defaultNamedCount) +
                                      " probes=" + std::to_string(probes.size()) +
                                      " semantically_consistent=" + std::to_string(consistentCandidates.size()) +
                                      " detail:" + detail);
            if (consistentCandidates.empty())
            {
                report.failures.push_back("UObject::Flags has no non-overlapping candidate satisfying flag semantics");
                return false;
            }
            if (consistentCandidates.size() != 1)
            {
                std::string offsets;
                for (const FlagsCandidate &candidate : consistentCandidates)
                {
                    if (!offsets.empty())
                        offsets += ",";
                    offsets += std::to_string(candidate.offset);
                }
                report.ambiguous = true;
                report.failures.push_back("UObject::Flags has multiple non-equivalent semantic candidates; offsets=" + offsets);
                return false;
            }
            selectedFlagsOffset = consistentCandidates.front().offset;
            report.evidence.push_back("UObject::Flags unique candidate offset=" +
                                      std::to_string(selectedFlagsOffset) +
                                      " hits=" + std::to_string(consistentCandidates.front().hits) +
                                      " tested=" + std::to_string(consistentCandidates.front().tested));
        }
        schema.uobject.flags = selectedFlagsOffset;

        const std::array<KnownFieldSpan, 6> resolvedFields = {{
            {schema.uobject.vtable, static_cast<int32_t>(sizeof(uintptr_t))},
            {schema.uobject.flags, static_cast<int32_t>(sizeof(int32_t))},
            {schema.uobject.internalIndex, static_cast<int32_t>(sizeof(int32_t))},
            {schema.uobject.classPointer, static_cast<int32_t>(sizeof(uintptr_t))},
            {schema.uobject.name, schema.fname.size},
            {schema.uobject.outer, static_cast<int32_t>(sizeof(uintptr_t))},
        }};
        for (size_t left = 0; left < resolvedFields.size(); ++left)
        {
            const auto &a = resolvedFields[left];
            if (a.offset < 0 || a.size <= 0 || a.offset > INT32_MAX - a.size)
            {
                report.failures.push_back("UObject field span is invalid; field_index=" + std::to_string(left));
                return false;
            }
            for (size_t right = left + 1; right < resolvedFields.size(); ++right)
            {
                const auto &b = resolvedFields[right];
                if (b.offset < 0 || b.size <= 0 || b.offset > INT32_MAX - b.size)
                {
                    report.failures.push_back("UObject field span is invalid; field_index=" + std::to_string(right));
                    return false;
                }
                if (a.offset < b.offset + b.size && b.offset < a.offset + a.size)
                {
                    report.ambiguous = true;
                    report.failures.push_back("UObject field spans overlap; first_offset=" + std::to_string(a.offset) +
                                              " first_size=" + std::to_string(a.size) +
                                              " second_offset=" + std::to_string(b.offset) +
                                              " second_size=" + std::to_string(b.size));
                    return false;
                }
            }
        }

        report.evidence.push_back("resolved UObject::InternalIndex and UObject::Class bootstrap fields");
        report.evidence.push_back("resolved UObject::Name through name-store cross-validation");
        return true;
    }

    bool SchemaProbeContext::ValidateUObjectSchema(EngineSchema &schema, SchemaResolutionReport &report) const
    {
        RequiredUObjectReads requiredReads(memory_, report);
        const uint64_t addressSpaceGeneration = memory_.AddressSpaceGeneration();
        if (!bootstrap_ || !bootstrap_->IsValid() || schema.uobject.internalIndex < 0 || schema.uobject.classPointer < 0)
            return false;
        FreshMemorySource freshMemory(memory_);
        ObjectStoreReader freshObjects(freshMemory, binding_.objectRoot.address, binding_.objects, binding_.decode);
        if (!freshObjects.Initialize() || freshObjects.Count() != bootstrap_->objects->Count())
        {
            report.evidenceComplete = false;
            report.failures.push_back("fresh UObject association could not reproduce the selected ObjectStore boundary");
            return false;
        }
        ObjectModelReader model(freshMemory, binding_, schema);
        if (!model.Initialize())
        {
            report.failures.push_back("object model initialization failed during UObject/name association validation");
            return false;
        }
        UObjectOuterValidationOptions outerOptions;
        outerOptions.objectClass = names_.objectClass;
        outerOptions.classClass = names_.classClass;
        const auto outerRelation = ValidateUObjectOuter(freshMemory, binding_, freshObjects, schema,
                                                        bootstrap_->objectSamples, outerOptions);
        report.evidence.push_back("UObject Outer ownership final fresh validation; " + outerRelation.detail);
        if (outerRelation.state != UObjectOuterValidationState::Match)
        {
            report.addressSpaceChanged = report.addressSpaceChanged || outerRelation.generationChanged;
            report.budgetExhausted = report.budgetExhausted || outerRelation.budgetExhausted;
            report.evidenceComplete = false;
            report.failures.push_back("selected UObject Outer ownership failed final fresh validation");
            return false;
        }
        size_t valid = 0;
        size_t indexFailures = 0;
        size_t nameFailures = 0;
        size_t classFailures = 0;
        size_t outerFailures = 0;
        size_t flagsFailures = 0;
        size_t classStoreFailures = 0;
        size_t outerStoreFailures = 0;
        size_t classNameFailures = 0;
        size_t metaClassFailures = 0;
        size_t metaStoreFailures = 0;
        size_t metaNameFailures = 0;
        size_t freshRevalidated = 0;
        std::unordered_set<std::string> objectNames, classNames;
        const auto inStore = [&](uintptr_t address)
        {
            const auto index = model.InternalIndex(address);
            return index && *index >= 0 && *index < bootstrap_->objects->Count() &&
                   freshObjects.ReadObject(*index, true).address == address;
        };
        const size_t extent = static_cast<size_t>(std::max(schema.uobject.outer + static_cast<int32_t>(sizeof(uintptr_t)),
                                                           schema.uobject.name + schema.fname.size));
        for (const auto &[index, address] : bootstrap_->objectSamples)
        {
            if (memory_.AddressSpaceGeneration() != addressSpaceGeneration)
            {
                report.addressSpaceChanged = true;
                report.evidenceComplete = false;
                report.failures.push_back("remote address-space generation changed during UObject candidate validation");
                return false;
            }
            const ObjectReadResult freshSlot = freshObjects.ReadObject(index, true);
            if (!freshSlot.IsValid() || freshSlot.address != address)
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation found an ObjectStore slot identity change");
                return false;
            }
            const auto internalIndex = model.InternalIndex(address);
            const auto cls = model.Class(address);
            const auto name = model.Name(address);
            const auto outer = model.Outer(address);
            const auto flags = model.Flags(address);
            if (!internalIndex || *internalIndex != index)
            {
                ++indexFailures;
                continue;
            }
            if (!name || name->empty())
            {
                ++nameFailures;
                continue;
            }
            if (!cls)
            {
                ++classFailures;
                continue;
            }
            if (!outer)
            {
                ++outerFailures;
                continue;
            }
            if (!flags)
            {
                ++flagsFailures;
                continue;
            }
            if (!memory_.IsReadable(*cls, extent))
            {
                ++classFailures;
                continue;
            }
            if (!inStore(*cls))
            {
                ++classStoreFailures;
                continue;
            }
            if (*outer && (!memory_.IsReadable(*outer, extent) || !inStore(*outer)))
            {
                ++outerStoreFailures;
                continue;
            }
            const auto className = model.Name(*cls);
            if (!className || className->empty())
            {
                ++classNameFailures;
                continue;
            }
            const auto metaClass = model.Class(*cls);
            if (!metaClass)
            {
                ++metaClassFailures;
                continue;
            }
            if (!memory_.IsReadable(*metaClass, extent))
            {
                ++metaClassFailures;
                continue;
            }
            if (!inStore(*metaClass))
            {
                ++metaStoreFailures;
                continue;
            }
            if (model.Name(*metaClass) != std::optional<std::string>("Class"))
            {
                ++metaNameFailures;
                continue;
            }
            const auto nameAddress = Add(address, schema.uobject.name);
            const auto outerAddress = Add(address, schema.uobject.outer);
            const auto flagsAddress = Add(address, schema.uobject.flags);
            std::vector<uint8_t> nameSnapshot(static_cast<size_t>(schema.fname.size));
            uintptr_t outerSnapshot = 0;
            int32_t flagsSnapshot = 0;
            if (!nameAddress || !outerAddress || !flagsAddress || nameSnapshot.empty() ||
                !memory_.ReadBytes(*nameAddress, nameSnapshot.data(), nameSnapshot.size()).Ok() ||
                !memory_.Read(*outerAddress, outerSnapshot) || !memory_.Read(*flagsAddress, flagsSnapshot) ||
                binding_.decode.objectOuter(outerSnapshot, *outerAddress) != *outer ||
                static_cast<uint32_t>(binding_.decode.objectFlags(flagsSnapshot, *flagsAddress)) != *flags)
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation could not capture selected fields");
                return false;
            }
            std::vector<uint8_t> freshName(nameSnapshot.size());
            uintptr_t freshOuter = 0;
            int32_t freshFlags = 0;
            const auto freshIndex = model.InternalIndex(address);
            const auto freshClass = model.Class(address);
            const auto freshNameValue = model.Name(address);
            const auto freshOuterValue = model.Outer(address);
            const auto freshFlagsValue = model.Flags(address);
            if (!freshIndex || *freshIndex != index || !freshClass || *freshClass != *cls ||
                !freshNameValue || *freshNameValue != *name || !freshOuterValue || *freshOuterValue != *outer ||
                !freshFlagsValue || *freshFlagsValue != *flags ||
                !memory_.ReadFreshBytes(*nameAddress, freshName.data(), freshName.size()).Ok() ||
                freshName != nameSnapshot ||
                !memory_.ReadFreshBytes(*outerAddress, &freshOuter, sizeof(freshOuter)).Ok() ||
                binding_.decode.objectOuter(freshOuter, *outerAddress) != *outer ||
                !memory_.ReadFreshBytes(*flagsAddress, &freshFlags, sizeof(freshFlags)).Ok() ||
                static_cast<uint32_t>(binding_.decode.objectFlags(freshFlags, *flagsAddress)) != *flags)
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation found a changed or unreadable selected field");
                return false;
            }
            if (!inStore(*cls) || (*outer && !inStore(*outer)))
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation found a class or outer outside the current object store");
                return false;
            }
            if (*outer)
            {
                const auto freshOuterClass = model.Class(*outer);
                if (!freshOuterClass || !inStore(*freshOuterClass))
                {
                    report.evidenceComplete = false;
                    report.failures.push_back("UObject final fresh validation found an outer with an invalid class target");
                    return false;
                }
            }
            const auto freshMetaClass = model.Class(*cls);
            const auto freshMetaNameAddress = freshMetaClass ? Add(*freshMetaClass, schema.uobject.name) : std::nullopt;
            int32_t rawFreshMetaName = 0;
            if (!freshMetaClass || !inStore(*freshMetaClass) || !freshMetaNameAddress ||
                !memory_.ReadFreshBytes(*freshMetaNameAddress, &rawFreshMetaName, sizeof(rawFreshMetaName)).Ok())
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation could not confirm the class metaclass");
                return false;
            }
            rawFreshMetaName = binding_.decode.nameIndex(rawFreshMetaName, *freshMetaNameAddress);
            if (model.Names().ReadName(rawFreshMetaName) != std::optional<std::string>("Class"))
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation metaclass name changed");
                return false;
            }
            ++freshRevalidated;
            ++valid;
            objectNames.insert(*name);
            classNames.insert(*className);
        }
        if (memory_.AddressSpaceGeneration() != addressSpaceGeneration)
        {
            report.addressSpaceChanged = true;
            report.evidenceComplete = false;
            report.failures.push_back("remote address-space generation changed during UObject final validation");
            return false;
        }
        const size_t tested = bootstrap_->objectSamples.size();
        const bool accepted = valid >= 5 && valid * 5 >= tested * 4 && objectNames.size() >= 3 && classNames.size() >= 2;
        report.evidence.push_back("UObject/name association tested=" + std::to_string(tested) + " valid=" + std::to_string(valid) +
                                  " distinct_names=" + std::to_string(objectNames.size()) + " distinct_classes=" + std::to_string(classNames.size()) +
                                  " fresh_revalidated=" + std::to_string(freshRevalidated) +
                                  " stages index=" + std::to_string(indexFailures) +
                                  " name=" + std::to_string(nameFailures) +
                                  " class=" + std::to_string(classFailures) +
                                  " outer=" + std::to_string(outerFailures) +
                                  " flags=" + std::to_string(flagsFailures) +
                                  " cls_store=" + std::to_string(classStoreFailures) +
                                  " outer_store=" + std::to_string(outerStoreFailures) +
                                  " cls_name=" + std::to_string(classNameFailures) +
                                  " meta=" + std::to_string(metaClassFailures) +
                                  " meta_store=" + std::to_string(metaStoreFailures) +
                                  " meta_name=" + std::to_string(metaNameFailures));
        if (!accepted)
            report.failures.push_back("UObject names, class identities and outers did not agree with the object store");
        return accepted;
    }
} // namespace nextdumper::ue::schema_probe
