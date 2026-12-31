#include "nextdumper/binding/BindingBuilder.hpp"

#include <algorithm>

#include "nextdumper/common/Hex.hpp"
#include "nextdumper/ue/SchemaResolver.hpp"

namespace nextdumper::binding
{
    namespace
    {
        using ::nextdumper::common::Hex;

        void MergeSource(std::string &target, const std::string &source)
        {
            const std::string value = source.empty() ? "unspecified" : source;
            if (target.empty())
                target = value;
            else if (target != value && target.find(value) == std::string::npos)
                target += "+" + value;
        }

        std::string ValidatedRootSource(const std::string &source)
        {
            return (source.empty() ? "unspecified" : source) + "+runtime-probe";
        }

        const char *RootTargetName(RootTarget target)
        {
            switch (target)
            {
            case RootTarget::Unknown:
                return "unknown";
            case RootTarget::GUObjectArray:
                return "guobjectarray";
            case RootTarget::ObjObjects:
                return "objobjects";
            case RootTarget::NamePool:
                return "namepool";
            }
            return "unknown";
        }

        const char *ObjectKindName(ObjectContainerKind kind)
        {
            return kind == ObjectContainerKind::Chunked ? "chunked" : "fixed";
        }

        const char *NameKindName(NameContainerKind kind)
        {
            return kind == NameContainerKind::Pool ? "pool" : "array";
        }

        std::string DescribeObjectLayout(const ObjectContainerLayout &layout)
        {
            return "kind=" + std::string(ObjectKindName(layout.kind)) +
                   " objects_offset=" + std::to_string(layout.objectsOffset) +
                   " count_offset=" + std::to_string(layout.numElementsOffset) +
                   " max_elements_offset=" + std::to_string(layout.maxElementsOffset) +
                   " max_chunks_offset=" + std::to_string(layout.maxChunksOffset) +
                   " num_chunks_offset=" + std::to_string(layout.numChunksOffset) +
                   " elements_per_chunk=" + std::to_string(layout.elementsPerChunk) +
                   " item_object_offset=" + std::to_string(layout.itemObjectOffset) +
                   " item_stride=" + std::to_string(layout.itemStride) +
                   " packed_pointers=" + std::to_string(layout.packedPointers) +
                   " item_index_offset=" + std::to_string(layout.itemIndexOffset) +
                   " item_serial_offset=" + std::to_string(layout.itemSerialOffset) +
                   " chunk_fields_validated=" + std::to_string(layout.chunkFieldsValidated);
        }

        std::string DescribeNameLayout(const NameContainerLayout &layout)
        {
            if (layout.kind == NameContainerKind::Array)
            {
                return "kind=" + std::string(NameKindName(layout.kind)) +
                       " chunks_offset=" + std::to_string(layout.array.chunksOffset) +
                       " elements_per_chunk=" + std::to_string(layout.array.elementsPerChunk) +
                       " entry_index_offset=" + std::to_string(layout.array.entryIndexOffset) +
                       " entry_string_offset=" + std::to_string(layout.array.entryStringOffset);
            }

            return "kind=" + std::string(NameKindName(layout.kind)) +
                   " blocks_offset=" + std::to_string(layout.pool.blocksOffset) +
                   " current_block_from_blocks=" + (layout.pool.currentBlockFromBlocks ? std::to_string(*layout.pool.currentBlockFromBlocks) : "unknown") +
                   " byte_cursor_from_blocks=" + (layout.pool.byteCursorFromBlocks ? std::to_string(*layout.pool.byteCursorFromBlocks) : "unknown") +
                   " publication_boundary=" + std::to_string(layout.pool.HasPublicationBoundary()) +
                   " blocks_bit=" + std::to_string(layout.pool.blocksBit) +
                   " entry_stride=" + std::to_string(layout.pool.entryStride) +
                   " entry_header_offset=" + std::to_string(layout.pool.entryHeaderOffset) +
                   " entry_string_offset=" + std::to_string(layout.pool.entryStringOffset) +
                   " entry_length_shift=" + std::to_string(layout.pool.entryLengthShift) +
                   " entry_wide_mask=" + std::to_string(layout.pool.entryWideMask);
        }
    } // namespace

    std::vector<BindingBuilder::ResolvedNameRoot> BindingBuilder::ResolveRoots(
        const std::vector<LocatedAddress> &candidates) const
    {
        std::vector<ResolvedNameRoot> roots;
        for (const LocatedAddress &candidate : candidates)
        {
            if (candidate.address == 0)
                continue;

            auto add = [&roots, &candidate](uintptr_t address)
            {
                if (address == 0)
                    return;
                const auto found = std::find_if(roots.begin(), roots.end(), [address](const ResolvedNameRoot &root)
                                                { return root.address == address; });
                if (found != roots.end())
                {
                    MergeSource(found->source, candidate.source);
                    return;
                }
                roots.push_back({address, candidate.source});
            };

            if (candidate.meaning == AddressMeaning::Direct || candidate.meaning == AddressMeaning::ResolvedValue)
                add(candidate.address);

            if (candidate.meaning == AddressMeaning::PointerSlot || candidate.meaning == AddressMeaning::Direct)
            {
                uintptr_t value = 0;
                if (memory_.Read(candidate.address, value))
                    add(value);
            }
        }
        return roots;
    }

    std::vector<BindingBuilder::ResolvedObjectRoot> BindingBuilder::ResolveObjectRoots(
        const std::vector<LocatedAddress> &candidates) const
    {
        constexpr int kMaxPointerDepth = 3;
        std::vector<ResolvedObjectRoot> roots;
        const auto add = [&roots](uintptr_t address, RootTarget target, int depth, const std::string &source)
        {
            if (address == 0 || depth > kMaxPointerDepth)
                return;
            for (ResolvedObjectRoot &root : roots)
            {
                if (root.address != address)
                    continue;
                if (root.target == RootTarget::Unknown && target != RootTarget::Unknown)
                    root.target = target;
                if (depth < root.depth)
                    root.depth = depth;
                MergeSource(root.source, source);
                return;
            }
            roots.push_back({address, target, depth, source});
        };

        for (const LocatedAddress &candidate : candidates)
        {
            if (candidate.address == 0)
                continue;
            if (candidate.meaning == AddressMeaning::Direct || candidate.meaning == AddressMeaning::ResolvedValue)
                add(candidate.address, candidate.target, 0, candidate.source);
            if (candidate.meaning == AddressMeaning::PointerSlot || candidate.meaning == AddressMeaning::Direct)
            {
                uintptr_t value = 0;
                if (memory_.Read(candidate.address, value))
                    add(value, candidate.target, 1, candidate.source);
            }
        }

        // ObjObjects/GUObjectArray 的符号候选可能是指针槽，有限追踪解引用链
        for (size_t index = 0; index < roots.size(); ++index)
        {
            if (roots[index].depth >= kMaxPointerDepth)
                continue;
            uintptr_t value = 0;
            if (!memory_.Read(roots[index].address, value) || value == 0 ||
                !memory_.IsReadable(value, sizeof(uintptr_t)))
                continue;
            add(value, roots[index].target, roots[index].depth + 1, roots[index].source);
        }
        return roots;
    }

    std::optional<RuntimeBinding> BindingBuilder::Build(const BindingCandidates &candidates,
                                                        const DecodePlan &decode,
                                                        const std::function<void(const std::string &)> &progress,
                                                        const BindingLayoutHints &hints) const
    {
        if (!decode.IsValid() || !hints.IsValid())
        {
            if (progress)
                progress("binding_validation accepted=0 reason=invalid-decode-plan-or-layout-hint");
            return std::nullopt;
        }

        const uint64_t generation = memory_.AddressSpaceGeneration();
        const auto objectRoots = ResolveObjectRoots(candidates.objectRoots);
        const auto nameRoots = ResolveRoots(candidates.nameRoots);
        if (progress)
            progress("binding_roots candidates_objects=" + std::to_string(candidates.objectRoots.size()) +
                     " candidates_names=" + std::to_string(candidates.nameRoots.size()) +
                     " resolved_objects=" + std::to_string(objectRoots.size()) +
                     " resolved_names=" + std::to_string(nameRoots.size()));
        if (objectRoots.empty() || nameRoots.empty())
        {
            if (progress)
                progress("binding_validation accepted=0 reason=object-or-name-root-unresolved");
            return std::nullopt;
        }

        ObjectLayoutDiscovery objectDiscovery(memory_);
        NameLayoutDiscovery nameDiscovery(memory_);
        ObjectLayoutProbe objectProbe(memory_);
        NameLayoutProbe nameProbe(memory_);
        std::optional<RuntimeBinding> bestBinding;
        double bestObjectScore = -1.0;
        double bestNameScore = -1.0;
        bool nameIdentityAmbiguous = false;
        size_t semanticRejections = 0;
        struct FixedIdentity
        {
            uintptr_t objects = 0;
            uintptr_t count = 0;
            uintptr_t capacity = 0;
            int32_t itemObjectOffset = -1;
            int32_t itemStride = -1;
            int32_t itemIndexOffset = -1;
            bool packedPointers = false;

            bool operator==(const FixedIdentity &) const = default;
        };
        struct ChunkedIdentity
        {
            uintptr_t chunks = 0;
            uintptr_t count = 0;
            uintptr_t capacity = 0;
            uintptr_t numChunks = 0;
            uintptr_t maxChunks = 0;
            int32_t elementsPerChunk = -1;
            int32_t itemObjectOffset = -1;
            int32_t itemStride = -1;
            int32_t itemIndexOffset = -1;
            bool packedPointers = false;

            bool operator==(const ChunkedIdentity &) const = default;
        };
        std::optional<FixedIdentity> validatedFixedIdentity;
        std::optional<ChunkedIdentity> validatedChunkedLayout;
        bool fixedIdentityAmbiguous = false;
        bool validatedChunkedIdentity = false;
        bool objectIdentityAmbiguous = false;
        bool objectSearchIncomplete = false;
        bool nameSearchIncomplete = false;
        const auto fixedIdentityFor = [](uintptr_t root, const ObjectContainerLayout &layout)
            -> std::optional<FixedIdentity>
        {
            const auto address = [root](int32_t offset) -> std::optional<uintptr_t>
            {
                if (offset < 0 || static_cast<uintptr_t>(offset) > UINTPTR_MAX - root)
                    return std::nullopt;
                return root + static_cast<uintptr_t>(offset);
            };
            const auto objects = address(layout.objectsOffset);
            const auto count = address(layout.numElementsOffset);
            const auto capacity = address(layout.maxElementsOffset);
            if (!objects || !count || !capacity)
                return std::nullopt;
            return FixedIdentity{*objects, *count, *capacity, layout.itemObjectOffset,
                                 layout.itemStride, layout.itemIndexOffset, layout.packedPointers};
        };
        const auto appliesTo = [](const std::optional<uintptr_t> &scope, uintptr_t root)
        { return !scope || *scope == root; };

        struct NameCandidates
        {
            uintptr_t root;
            std::string source;
            std::vector<std::pair<NameContainerLayout, double>> layouts;
            std::vector<LayoutProbeReport> reports;
            bool searchIncomplete = false;
        };
        std::vector<NameCandidates> discoveredNames;
        for (const ResolvedNameRoot &resolvedNameRoot : nameRoots)
        {
            const uintptr_t nameRoot = resolvedNameRoot.address;
            if (progress)
                progress("binding: probing name root=" + Hex(nameRoot));
            NameCandidates group;
            group.root = nameRoot;
            group.source = resolvedNameRoot.source;
            const bool suppliedLayout = hints.names && appliesTo(hints.nameRoot, nameRoot);
            if (suppliedLayout)
                group.layouts = {{*hints.names, 1.0}};
            else
                group.layouts = nameDiscovery.Discover(nameRoot, decode, 32, group.searchIncomplete);
            for (const auto &[layout, score] : group.layouts)
            {
                (void)score;
                group.reports.push_back(nameProbe.Validate(nameRoot, layout, decode, !suppliedLayout));
                group.searchIncomplete = group.searchIncomplete || group.reports.back().incomplete;
            }
            const size_t accepted = static_cast<size_t>(std::count_if(group.reports.begin(), group.reports.end(),
                                                                      [](const LayoutProbeReport &report)
                                                                      { return report.accepted; }));
            if (accepted > 1 && progress)
                progress("binding: deferring name-layout ambiguity to semantic validation at root=" + Hex(nameRoot));
            nameSearchIncomplete = nameSearchIncomplete || group.searchIncomplete;
            if (progress)
            {
                progress("binding_name_root root=" + Hex(nameRoot) +
                         " candidates=" + std::to_string(group.layouts.size()) +
                         " search_incomplete=" + std::to_string(group.searchIncomplete) +
                         " validated=" + std::to_string(accepted) + " ambiguous=" + std::to_string(accepted > 1));
                for (size_t index = 0; index < group.layouts.size(); ++index)
                {
                    const auto &report = group.reports[index];
                    progress("binding_name_candidate root=" + Hex(nameRoot) +
                             " index=" + std::to_string(index) + " " + DescribeNameLayout(group.layouts[index].first) +
                             " score=" + std::to_string(group.layouts[index].second) +
                             " accepted=" + std::to_string(report.accepted) +
                             " tested=" + std::to_string(report.tested) + " valid=" + std::to_string(report.valid));
                    for (const auto &failure : report.failures)
                        progress("binding_name_failure root=" + Hex(nameRoot) +
                                 " index=" + std::to_string(index) + " " + failure);
                    for (const auto &evidence : report.evidence)
                        progress("binding_name_evidence root=" + Hex(nameRoot) +
                                 " index=" + std::to_string(index) + " " + evidence);
                }
            }
            discoveredNames.push_back(std::move(group));
        }
        if (nameSearchIncomplete)
        {
            if (progress)
                progress("binding_validation accepted=0 reason=name-candidate-search-incomplete");
            return std::nullopt;
        }

        // 等价根节点必须指代相同的 table slots，而不仅仅是相同的首个 block
        // 解码器回调函数接收的是槽位地址，因此这种机制同样保证了其输入参数的稳定性
        const auto samePool = [](uintptr_t leftRoot, const NamePoolLayout &left,
                                 uintptr_t rightRoot, const NamePoolLayout &right)
        {
            const auto leftAddresses = left.Locate(leftRoot);
            const auto rightAddresses = right.Locate(rightRoot);
            if (!leftAddresses || !rightAddresses)
                return false;
            return leftAddresses->blocks == rightAddresses->blocks &&
                   leftAddresses->currentBlock == rightAddresses->currentBlock &&
                   leftAddresses->byteCursor == rightAddresses->byteCursor &&
                   left.blocksBit == right.blocksBit && left.entryStride == right.entryStride &&
                   left.entryHeaderOffset == right.entryHeaderOffset && left.entryStringOffset == right.entryStringOffset &&
                   left.entryLengthShift == right.entryLengthShift && left.entryWideMask == right.entryWideMask;
        };
        const auto sameNameLayout = [&](uintptr_t leftRoot, const NameContainerLayout &left,
                                        uintptr_t rightRoot, const NameContainerLayout &right)
        {
            if (left.kind != right.kind)
                return false;
            if (left.kind == NameContainerKind::Pool)
                return samePool(leftRoot, left.pool, rightRoot, right.pool);
            if (leftRoot > UINTPTR_MAX - static_cast<uintptr_t>(left.array.chunksOffset) ||
                rightRoot > UINTPTR_MAX - static_cast<uintptr_t>(right.array.chunksOffset))
                return false;
            const uintptr_t leftChunks = leftRoot + static_cast<uintptr_t>(left.array.chunksOffset);
            const uintptr_t rightChunks = rightRoot + static_cast<uintptr_t>(right.array.chunksOffset);
            if ((left.array.numElementsOffset >= 0) != (right.array.numElementsOffset >= 0))
                return false;
            if (left.array.numElementsOffset >= 0 &&
                (leftRoot > UINTPTR_MAX - static_cast<uintptr_t>(left.array.numElementsOffset) ||
                 rightRoot > UINTPTR_MAX - static_cast<uintptr_t>(right.array.numElementsOffset) ||
                 leftRoot + static_cast<uintptr_t>(left.array.numElementsOffset) !=
                     rightRoot + static_cast<uintptr_t>(right.array.numElementsOffset)))
                return false;
            return leftChunks == rightChunks && left.array.elementsPerChunk == right.array.elementsPerChunk &&
                   left.array.entryIndexOffset == right.array.entryIndexOffset &&
                   left.array.entryStringOffset == right.array.entryStringOffset;
        };
        struct ValidatedNameIdentity
        {
            uintptr_t root = 0;
            NameContainerLayout layout;
        };
        std::vector<ValidatedNameIdentity> validatedNames;

        for (const ResolvedObjectRoot &objectRoot : objectRoots)
        {
            if (progress)
                progress("binding: probing object root=" + Hex(objectRoot.address) +
                         " target=" + RootTargetName(objectRoot.target) +
                         " depth=" + std::to_string(objectRoot.depth));
            std::vector<std::pair<ObjectContainerLayout, double>> objectLayouts;
            bool objectCandidatesIncomplete = false;
            if (hints.objects && appliesTo(hints.objectRoot, objectRoot.address))
            {
                objectLayouts = {{*hints.objects, 1.0}};
            }
            else
            {
                if (objectRoot.target != RootTarget::Unknown)
                {
                    const StandardObjectLayoutResult standard =
                        objectDiscovery.DiscoverStandard(objectRoot.address, objectRoot.target, decode);
                    objectCandidatesIncomplete = standard.candidateOverflow;
                    for (const std::string &line : standard.Evidence)
                    {
                        if (progress)
                            progress("binding_object_standard " + line);
                    }
                    objectLayouts = standard.Layouts;
                }
                if (objectLayouts.empty() && !objectCandidatesIncomplete)
                {
                    // 标准候选被数据否定后按结构族探测；固定族保留 P/Max/Num 的字段身份
                    const ObjectLayoutDiscoveryResult discovered =
                        objectDiscovery.Discover(objectRoot.address, decode);
                    objectCandidatesIncomplete = discovered.candidateOverflow || discovered.fixedProbeIncomplete ||
                                                 discovered.chunkProbeIncomplete;
                    for (const std::string &line : discovered.Evidence)
                    {
                        if (progress)
                            progress("binding_object_discovered " + line);
                    }
                    objectLayouts = discovered.Layouts;
                }
            }
            if (objectCandidatesIncomplete)
            {
                objectSearchIncomplete = true;
                if (progress)
                    progress("binding_object_root root=" + Hex(objectRoot.address) +
                             " accepted=0 reason=object-candidate-search-incomplete");
                continue;
            }
            size_t acceptedObjectLayouts = 0;
            for (const auto &[objectLayout, objectScore] : objectLayouts)
            {
                const LayoutProbeReport objectReport = objectProbe.Validate(objectRoot.address, objectLayout, decode);
                if (progress)
                {
                    progress("binding_object_candidate root=" + Hex(objectRoot.address) + " " +
                             DescribeObjectLayout(objectLayout) + " score=" + std::to_string(objectScore) +
                             " accepted=" + std::to_string(objectReport.accepted) +
                             " tested=" + std::to_string(objectReport.tested) + " valid=" + std::to_string(objectReport.valid));
                    for (const auto &failure : objectReport.failures)
                        progress("binding_object_failure root=" + Hex(objectRoot.address) + " " + failure);
                    for (const auto &evidence : objectReport.evidence)
                        progress("binding_object_evidence root=" + Hex(objectRoot.address) + " " + evidence);
                }
                objectSearchIncomplete = objectSearchIncomplete || objectReport.incomplete;
                if (!objectReport.accepted)
                    continue;
                ++acceptedObjectLayouts;
                for (const auto &group : discoveredNames)
                {
                    const uintptr_t nameRoot = group.root;
                    const auto &nameLayouts = group.layouts;
                    for (size_t nameIndex = 0; nameIndex < nameLayouts.size(); ++nameIndex)
                    {
                        const auto &[nameLayout, nameScore] = nameLayouts[nameIndex];
                        const auto &nameReport = group.reports[nameIndex];
                        if (!nameReport.accepted)
                            continue;
                        if (nameLayout.kind == NameContainerKind::Pool &&
                            !nameLayout.pool.HasPublicationBoundary() &&
                            !(hints.allowFullBlockNameBound && appliesTo(hints.nameRoot, nameRoot)))
                            continue;

                        RuntimeBinding binding;
                        binding.objectRoot = LocatedAddress{objectRoot.address, AddressMeaning::ResolvedValue, 90,
                                                            ValidatedRootSource(objectRoot.source), objectRoot.target};
                        binding.nameRoot = LocatedAddress{nameRoot, AddressMeaning::ResolvedValue, 90,
                                                          ValidatedRootSource(group.source)};
                        binding.objects = objectLayout;
                        binding.names = nameLayout;
                        binding.decode = decode;
                        binding.uobject = hints.uobject && appliesTo(hints.uobjectRoot, objectRoot.address)
                                              ? hints.uobject
                                              : std::nullopt;
                        binding.report.staticCandidatesFound = true;
                        binding.report.objectContainerValidated = true;
                        binding.report.nameContainerValidated = true;
                        ue::SchemaResolutionReport semantics;
                        auto objectSchema = std::make_shared<ue::EngineSchema>();
                        binding.report.semanticValidationPassed =
                            ue::ValidateBindingObjects(memory_, binding, semantics, objectSchema.get());
                        if (!semantics.evidenceComplete || !semantics.searchComplete || semantics.ambiguous)
                        {
                            objectSearchIncomplete = true;
                            nameSearchIncomplete = true;
                            binding.report.semanticValidationPassed = false;
                        }
                        if (!binding.report.semanticValidationPassed)
                        {
                            ++semanticRejections;
                            if (progress)
                            {
                                progress("binding_semantics status=rejected object_root=" + Hex(objectRoot.address) +
                                         " name_root=" + Hex(nameRoot) +
                                         " object_layout={" + DescribeObjectLayout(objectLayout) +
                                         "} name_candidate_index=" + std::to_string(nameIndex) +
                                         " name_layout={" + DescribeNameLayout(nameLayout) + "}");
                                for (const auto &failure : semantics.failures)
                                    progress("binding_semantics failure=" + failure);
                                for (const auto &evidence : semantics.evidence)
                                    progress("binding_semantics evidence=" + evidence);
                            }
                            continue;
                        }
                        const auto previousName = std::find_if(validatedNames.begin(), validatedNames.end(),
                                                               [&](const ValidatedNameIdentity &identity)
                                                               {
                                                                   return sameNameLayout(identity.root, identity.layout,
                                                                                         nameRoot, nameLayout);
                                                               });
                        if (previousName == validatedNames.end())
                        {
                            nameIdentityAmbiguous = nameIdentityAmbiguous || !validatedNames.empty();
                            validatedNames.push_back({nameRoot, nameLayout});
                        }
                        if (objectLayout.kind == ObjectContainerKind::Fixed)
                        {
                            const auto identity = fixedIdentityFor(objectRoot.address, objectLayout);
                            if (!identity)
                            {
                                fixedIdentityAmbiguous = true;
                                continue;
                            }
                            if (!validatedFixedIdentity)
                                validatedFixedIdentity = *identity;
                            else if (*validatedFixedIdentity != *identity)
                                fixedIdentityAmbiguous = true;
                            fixedIdentityAmbiguous = fixedIdentityAmbiguous || validatedChunkedIdentity;
                        }
                        else
                        {
                            const auto address = [root = objectRoot.address](int32_t offset) -> std::optional<uintptr_t>
                            {
                                if (offset < 0)
                                    return uintptr_t{0};
                                if (static_cast<uintptr_t>(offset) > UINTPTR_MAX - root)
                                    return std::nullopt;
                                return root + static_cast<uintptr_t>(offset);
                            };
                            const auto chunks = address(objectLayout.objectsOffset);
                            const auto count = address(objectLayout.numElementsOffset);
                            const auto capacity = address(objectLayout.maxElementsOffset);
                            const auto numChunks = address(objectLayout.numChunksOffset);
                            const auto maxChunks = address(objectLayout.maxChunksOffset);
                            if (!chunks || !count || !capacity || !numChunks || !maxChunks)
                            {
                                objectIdentityAmbiguous = true;
                                continue;
                            }
                            const ChunkedIdentity identity{*chunks, *count, *capacity, *numChunks, *maxChunks,
                                                           objectLayout.elementsPerChunk, objectLayout.itemObjectOffset,
                                                           objectLayout.itemStride, objectLayout.itemIndexOffset,
                                                           objectLayout.packedPointers};
                            if (validatedChunkedLayout && *validatedChunkedLayout != identity)
                                objectIdentityAmbiguous = true;
                            else
                                validatedChunkedLayout = identity;
                            validatedChunkedIdentity = true;
                            fixedIdentityAmbiguous = fixedIdentityAmbiguous || validatedFixedIdentity.has_value();
                        }
                        binding.objectSchema = std::move(objectSchema);
                        binding.report.evidence.insert(binding.report.evidence.end(), semantics.evidence.begin(), semantics.evidence.end());
                        binding.report.evidence.push_back("object_root=" + Hex(objectRoot.address));
                        binding.report.evidence.push_back("name_root=" + Hex(nameRoot));
                        binding.report.evidence.push_back("object_layout_candidates=" + std::to_string(objectLayouts.size()));
                        binding.report.evidence.push_back("selected_object_layout: " + DescribeObjectLayout(objectLayout));
                        binding.report.evidence.push_back("object layout score=" + std::to_string(objectScore));
                        binding.report.evidence.push_back("object_probe tested=" + std::to_string(objectReport.tested) +
                                                          " valid=" + std::to_string(objectReport.valid) +
                                                          " confidence=" + std::to_string(objectReport.confidence));
                        binding.report.evidence.push_back("name_layout_candidates=" + std::to_string(nameLayouts.size()));
                        for (size_t candidateIndex = 0; candidateIndex < nameLayouts.size(); ++candidateIndex)
                        {
                            binding.report.evidence.push_back(
                                "name_layout_candidate[" + std::to_string(candidateIndex) + "] score=" +
                                std::to_string(nameLayouts[candidateIndex].second) + " " +
                                DescribeNameLayout(nameLayouts[candidateIndex].first));
                        }
                        binding.report.evidence.push_back("selected_name_layout: " + DescribeNameLayout(nameLayout));
                        binding.report.evidence.push_back("name layout score=" + std::to_string(nameScore));
                        binding.report.evidence.push_back("name_probe tested=" + std::to_string(nameReport.tested) +
                                                          " valid=" + std::to_string(nameReport.valid) +
                                                          " confidence=" + std::to_string(nameReport.confidence));
                        binding.report.evidence.insert(binding.report.evidence.end(), objectReport.evidence.begin(), objectReport.evidence.end());
                        binding.report.evidence.insert(binding.report.evidence.end(), nameReport.evidence.begin(), nameReport.evidence.end());
                        const bool equivalentPool = bestBinding && nameLayout.kind == NameContainerKind::Pool &&
                                                    bestBinding->names.kind == NameContainerKind::Pool &&
                                                    samePool(nameRoot, nameLayout.pool, bestBinding->nameRoot.address,
                                                             bestBinding->names.pool);
                        const bool fullerRoot = equivalentPool && nameLayout.pool.blocksOffset > 0 &&
                                                bestBinding->names.pool.blocksOffset == 0;
                        const bool aliasOfFullRoot = equivalentPool && nameLayout.pool.blocksOffset == 0 &&
                                                     bestBinding->names.pool.blocksOffset > 0;
                        if (!bestBinding || objectScore > bestObjectScore ||
                            (objectScore == bestObjectScore &&
                             (fullerRoot || (!aliasOfFullRoot && nameScore > bestNameScore))))
                        {
                            if (fullerRoot && progress)
                                progress("binding_name_equivalent previous_root=" + Hex(bestBinding->nameRoot.address) +
                                         " selected_root=" + Hex(nameRoot) + " reason=validated-full-root");
                            bestObjectScore = objectScore;
                            bestNameScore = nameScore;
                            bestBinding = std::move(binding);
                        }
                    }
                }
            }
            if (progress)
                progress("binding_object_root root=" + Hex(objectRoot.address) +
                         " target=" + RootTargetName(objectRoot.target) +
                         " depth=" + std::to_string(objectRoot.depth) +
                         " candidates=" + std::to_string(objectLayouts.size()) +
                         " accepted=" + std::to_string(acceptedObjectLayouts) +
                         " rejected=" + std::to_string(objectLayouts.size() - acceptedObjectLayouts));
        }
        if (memory_.AddressSpaceGeneration() != generation)
        {
            if (progress)
                progress("binding_validation accepted=0 reason=address-space-generation-changed");
            return std::nullopt;
        }
        if (objectSearchIncomplete || nameSearchIncomplete || nameIdentityAmbiguous)
        {
            if (progress)
                progress("binding_validation accepted=0 reason=candidate-search-incomplete object=" +
                         std::to_string(objectSearchIncomplete) + " name=" + std::to_string(nameSearchIncomplete) +
                         " name_identity_ambiguous=" + std::to_string(nameIdentityAmbiguous));
            return std::nullopt;
        }
        if (fixedIdentityAmbiguous || objectIdentityAmbiguous)
        {
            if (progress)
                progress("binding_validation accepted=0 reason=object-identity-ambiguous");
            return std::nullopt;
        }
        if (bestBinding && progress)
            progress("binding_name_selected root=" + Hex(bestBinding->nameRoot.address) + " " +
                     DescribeNameLayout(bestBinding->names));
        if (progress)
            progress("binding_validation accepted=" + std::to_string(bestBinding.has_value()) +
                     " semantic_rejections=" + std::to_string(semanticRejections));
        return bestBinding;
    }
} // namespace nextdumper::binding
