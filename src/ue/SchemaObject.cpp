#include "ProbeContext.hpp"

#include <algorithm>
#include <array>
#include <unordered_set>

namespace nextdumper::ue::schema_probe
{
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
            std::unordered_set<std::string> uniqueNames;
            std::vector<std::string> candidateSamples;
            for (const auto &[index, object] : samples)
            {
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
                                          " diagnostic_score=" + std::to_string(candidateScore));
            }
            if (hits >= 8 && indexAliasHits * 10 >= hits * 9)
            {
                report.evidence.push_back("UObject::Name candidate rejected; index aliases dominate offset=" +
                                          std::to_string(offset) + " aliases=" + std::to_string(indexAliasHits) +
                                          " valid_names=" + std::to_string(hits));
                continue;
            }
            if (hits >= 8 && knownHits >= 1 && uniqueHits >= 8)
                nameOffsetCandidates.push_back({offset, hits, knownHits, uniqueHits, indexAliasHits, candidateSamples});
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
        struct NameFNameCandidate
        {
            NameOffsetCandidate name;
            FNameLayoutCandidate fname;
        };
        std::vector<NameFNameCandidate> nameFNameCandidates;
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
                    const auto address = Add(object, nameCandidate.offset);
                    int32_t rawComparisonIndex = 0;
                    if (!address || !memory_.Read(*address, rawComparisonIndex))
                        continue;
                    rawComparisonIndex = binding_.decode.nameIndex(rawComparisonIndex, *address);
                    const auto comparisonName = candidateNames.ReadName(rawComparisonIndex);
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
                                else if (asciiEqualIgnoreCase(*displayName, "None"))
                                    ++candidate.displayNoneHits;
                                else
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
                            ++candidate.numberReadable;
                            candidate.nonZeroNumberHits += number != 0;
                            candidate.numberIndexHits += number == static_cast<uint32_t>(index);
                        }
                    }
                }
                candidate.uniqueNames = static_cast<int32_t>(candidateNamesSeen.size());
                if (static_cast<size_t>(candidate.comparisonHits) < minimumAssociatedSamples)
                {
                    report.evidence.push_back("UObject::Name/FName tuple rejected by necessary final association coverage; name_offset=" +
                                              std::to_string(nameCandidate.offset) + " fname_size=" +
                                              std::to_string(candidate.size) + " case_preserving=" +
                                              std::to_string(candidate.casePreserving) + " outline_number=" +
                                              std::to_string(candidate.outlineNumber) + " comparison_hits=" +
                                              std::to_string(candidate.comparisonHits) + " required=" +
                                              std::to_string(minimumAssociatedSamples));
                    continue;
                }
                if ((candidate.casePreserving && !hasPositiveDisplayEvidence(candidate)) ||
                    candidate.numberIndexHits * 2 > static_cast<int32_t>(samples.size()) ||
                    (candidate.comparisonHits >= 8 && candidate.nameIndexAliasHits * 10 >= candidate.comparisonHits * 9) ||
                    (candidate.outlineNumber && candidate.outlinedNumberHits < 2) ||
                    candidate.comparisonHits < 8 || candidate.uniqueNames < 8)
                    continue;

                const bool duplicate = std::any_of(nameFNameCandidates.begin(), nameFNameCandidates.end(),
                                                   [&](const NameFNameCandidate &existing)
                                                   {
                                                       return existing.name.offset == nameCandidate.offset &&
                                                              existing.fname.PhysicalLayout() == candidate.PhysicalLayout() &&
                                                              existing.fname.casePreserving == candidate.casePreserving &&
                                                              existing.fname.outlineNumber == candidate.outlineNumber &&
                                                              existing.fname.displayLayout == candidate.displayLayout;
                                                   });
                if (!duplicate)
                    nameFNameCandidates.push_back({nameCandidate, candidate});
            }
        }
        if (nameFNameCandidates.empty())
        {
            report.failures.push_back("UObject::Name and FName physical candidates have no combined semantic solution; name_offsets=" +
                                      std::to_string(nameOffsetCandidates.size()) +
                                      " fname_layout_seeds=" + std::to_string(layoutSeeds.size()));
            return false;
        }
        if (nameFNameCandidates.size() != 1)
        {
            std::string candidates;
            for (const NameFNameCandidate &candidate : nameFNameCandidates)
            {
                if (!candidates.empty())
                    candidates += ",";
                candidates += std::to_string(candidate.name.offset) + "/" +
                              std::to_string(candidate.fname.size) + "/" +
                              std::to_string(candidate.fname.casePreserving) + "/" +
                              std::to_string(candidate.fname.outlineNumber) + "/" +
                              std::to_string(static_cast<int>(candidate.fname.displayLayout));
            }
            report.ambiguous = true;
            report.failures.push_back("UObject::Name/FName physical candidate tuple is ambiguous; candidates=" + candidates);
            return false;
        }
        const NameFNameCandidate &selectedNameFName = nameFNameCandidates.front();
        const NameOffsetCandidate &selectedNameOffset = selectedNameFName.name;
        const int32_t bestNameOffset = selectedNameOffset.offset;
        const FNameLayoutCandidate selectedFName = selectedNameFName.fname;
        schema.uobject.name = bestNameOffset;
        report.evidence.push_back("resolved unique UObject::Name/FName tuple; name_offset=" +
                                  std::to_string(bestNameOffset) + " candidates=" +
                                  std::to_string(nameFNameCandidates.size()) +
                                  " name_hits=" + std::to_string(selectedNameOffset.hits) +
                                  " unique_names=" + std::to_string(selectedNameOffset.uniqueHits) +
                                  " name_known_hits=" + std::to_string(selectedNameOffset.knownHits));
        for (const std::string &sample : selectedNameOffset.samples)
            report.evidence.push_back("UObject::Name sample: " + sample);
        schema.features.casePreservingName = selectedFName.casePreserving;
        schema.features.outlineNumberName = selectedFName.outlineNumber;
        schema.features.fnameDisplayLayout = selectedFName.displayLayout;
        schema.fname = selectedFName.Schema();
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
                                  " source=" + std::string(hasUObjectHint ? "analysis-constrained" : "candidate"));

        addKnownField(schema.uobject.name, schema.fname.size);
        std::unordered_set<int32_t> sampledStoreIndices;
        for (const auto &[index, object] : samples)
        {
            (void)object;
            sampledStoreIndices.insert(index);
        }
        std::vector<int32_t> indexCandidates;
        for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x80; offset += 4)
        {
            if (overlapsKnownField(offset, static_cast<int32_t>(sizeof(int32_t))))
                continue;
            size_t matches = 0;
            for (const auto &[index, object] : samples)
            {
                const auto address = Add(object, offset);
                if (!address)
                    continue;
                int32_t value = 0;
                if (memory_.Read(*address, value) && value >= 0 && value < bootstrap_->objects->Count() &&
                    bootstrap_->objects->ReadObject(value).address == object)
                    ++matches;
            }
            if (matches >= 5 && matches * 5 >= samples.size() * 4 && sampledStoreIndices.size() >= 2)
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
            const auto storedObject = [&](uintptr_t object) -> bool
            {
                const auto indexAddress = Add(object, indexOffset);
                if (!indexAddress)
                    return false;
                int32_t storedIndex = -1;
                if (!memory_.Read(*indexAddress, storedIndex) || storedIndex < 0 ||
                    storedIndex >= bootstrap_->objects->Count())
                    return false;
                return bootstrap_->objects->ReadObject(storedIndex).address == object;
            };
            for (int32_t offset = static_cast<int32_t>(sizeof(uintptr_t)); offset <= 0x70; offset += 4)
            {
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
                    int32_t rawClassName = 0;
                    if (!classNameAddress || !memory_.Read(*classNameAddress, rawClassName))
                        continue;
                    rawClassName = binding_.decode.nameIndex(rawClassName, *classNameAddress);
                    const auto className = names.ReadName(rawClassName);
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
                    int32_t rawMetaName = 0;
                    if (!metaNameAddress || !memory_.Read(*metaNameAddress, rawMetaName))
                        continue;
                    rawMetaName = binding_.decode.nameIndex(rawMetaName, *metaNameAddress);
                    if (names.ReadName(rawMetaName) != std::optional<std::string>("Class"))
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
                if (overlapsKnownField(offset, pointerSize))
                    continue;
                sourceOuterOffsets.push_back(offset);
            }
            const auto readObjectName = [&](uintptr_t object)
            { return ReadObjectName(memory_, binding_, schema, names, object); };
            // 按对象自身记录的序号回读，地址一致才说明它确实是存储中的这个对象
            const auto storedObject = [&](uintptr_t object) -> bool
            {
                const auto indexAddress = Add(object, schema.uobject.internalIndex);
                if (!indexAddress)
                    return false;
                int32_t storedIndex = 0;
                if (!memory_.Read(*indexAddress, storedIndex))
                    return false;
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
            { return ReadObjectName(memory_, binding_, schema, names, object); };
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
        const uint64_t addressSpaceGeneration = memory_.AddressSpaceGeneration();
        if (!bootstrap_ || !bootstrap_->IsValid() || schema.uobject.internalIndex < 0 || schema.uobject.classPointer < 0)
            return false;
        ObjectModelReader model(memory_, binding_, schema);
        if (!model.Initialize())
        {
            report.failures.push_back("object model initialization failed during UObject/name association validation");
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
                   bootstrap_->objects->ReadObject(*index).address == address;
        };
        const auto freshInStore = [&](uintptr_t address)
        {
            const auto index = model.InternalIndex(address, true);
            return index && *index >= 0 && *index < bootstrap_->objects->Count() &&
                   bootstrap_->objects->ReadObject(*index).address == address;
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
            const auto freshIndex = model.InternalIndex(address, true);
            const auto freshClass = model.Class(address, true);
            std::vector<uint8_t> freshName(nameSnapshot.size());
            uintptr_t freshOuter = 0;
            int32_t freshFlags = 0;
            if (!freshIndex || *freshIndex != index || !freshClass || *freshClass != *cls ||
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
            if (!freshInStore(*cls) || (*outer && !freshInStore(*outer)))
            {
                report.evidenceComplete = false;
                report.failures.push_back("UObject final fresh validation found a class or outer outside the current object store");
                return false;
            }
            if (*outer)
            {
                const auto freshOuterClass = model.Class(*outer, true);
                if (!freshOuterClass || !freshInStore(*freshOuterClass))
                {
                    report.evidenceComplete = false;
                    report.failures.push_back("UObject final fresh validation found an outer with an invalid class target");
                    return false;
                }
            }
            const auto freshMetaClass = model.Class(*cls, true);
            const auto freshMetaNameAddress = freshMetaClass ? Add(*freshMetaClass, schema.uobject.name) : std::nullopt;
            int32_t rawFreshMetaName = 0;
            if (!freshMetaClass || !freshInStore(*freshMetaClass) || !freshMetaNameAddress ||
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
