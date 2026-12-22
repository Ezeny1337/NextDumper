#include "ArtifactMetadata.hpp"

#include <map>
#include <ostream>
#include <set>
#include <string>
#include <vector>

#include "nextdumper/common/Hex.hpp"
#include "nextdumper/generation/JsonExport.hpp"

namespace nextdumper::generation::detail
{
    using ::nextdumper::app::RuntimeContext;
    using ::nextdumper::binding::NameContainerKind;
    using ::nextdumper::binding::ObjectContainerKind;
    using ::nextdumper::binding::RuntimeBinding;
    using ::nextdumper::common::Hex;
    using ::nextdumper::ir::ReflectionStats;
    using ::nextdumper::ir::TypeIR;
    using ::nextdumper::ue::EngineSchema;
    using ::nextdumper::ue::FNameDisplayLayout;
    using ::nextdumper::ue::FNameNumberLayout;
    using ::nextdumper::ue::SchemaLayoutVariantName;

    namespace
    {
        void WriteSerialCandidatesJson(std::ostream &stream, const std::vector<binding::ObjectSerialCandidate> &candidates)
        {
            stream << '[';
            for (size_t index = 0; index < candidates.size(); ++index)
            {
                if (index)
                    stream << ',';
                const auto &candidate = candidates[index];
                stream << "{\"offset\":" << candidate.offset << ",\"targets\":" << candidate.targets
                       << ",\"distinct_serials\":" << candidate.distinctSerials << ",\"owners\":" << candidate.owners << '}';
            }
            stream << ']';
        }

        void WriteObjectSerialEvidenceJson(std::ostream &stream, const binding::ObjectSerialEvidence &evidence)
        {
            using Limits = binding::ObjectSerialDiscoveryLimits;
            stream << "{\"status\":\"" << EscapeJson(evidence.status)
                   << "\",\"selected_offset\":" << evidence.selectedOffset
                   << ",\"object_slots\":" << evidence.objectSlots << ",\"scanned_slots\":" << evidence.scannedSlots
                   << ",\"scan_complete\":" << (evidence.scanComplete ? "true" : "false")
                   << ",\"reference_reads\":" << evidence.referenceReads
                   << ",\"reference_owner_slots\":" << evidence.referenceOwnerSlots
                   << ",\"reference_classes\":" << evidence.referenceClasses
                   << ",\"non_null_references\":" << evidence.nonNullReferences
                   << ",\"stable_targets\":" << evidence.stableTargets
                   << ",\"stable_owners\":" << evidence.stableOwners
                   << ",\"stable_distinct_serials\":" << evidence.stableDistinctSerials
                   << ",\"unmatched_samples\":" << evidence.unmatchedSamples
                   << ",\"matching_samples\":" << evidence.matchingSamples
                   << ",\"matching_targets\":" << evidence.matchingTargets
                   << ",\"matching_owners\":" << evidence.matchingOwners
                   << ",\"matching_distinct_serials\":" << evidence.matchingDistinctSerials
                   << ",\"confirmation_offset\":" << evidence.confirmationOffset
                   << ",\"confirmation_reads\":" << evidence.confirmationReads
                   << ",\"validated_targets\":" << evidence.validatedTargets
                   << ",\"validated_owners\":" << evidence.validatedOwners
                   << ",\"validated_distinct_serials\":" << evidence.validatedDistinctSerials
                   << ",\"generation_before\":" << evidence.generationBefore
                   << ",\"generation_after\":" << evidence.generationAfter
                   << ",\"generation_status\":\"" << EscapeJson(evidence.generationStatus) << '"'
                   << ",\"boundary_status\":\"" << EscapeJson(evidence.boundaryStatus) << '"'
                   << ",\"boundary_slots\":" << evidence.boundarySlots
                   << ",\"item_bytes\":" << evidence.itemBytes
                   << ",\"max_windows\":" << Limits::kMaxWindows
                   << ",\"max_reference_reads\":" << Limits::kMaxReferenceReads
                   << ",\"max_reference_reads_per_class\":" << Limits::kMaxReferenceReadsPerClass
                   << ",\"max_owners_per_class\":" << Limits::kMaxOwnersPerClass
                   << ",\"owner_budget_scope\":\"matching-owners\""
                   << ",\"max_target_samples\":" << Limits::kMaxTargetSamples
                   << ",\"max_samples_per_owner\":" << Limits::kMaxSamplesPerOwner
                   << ",\"max_samples_per_target\":" << Limits::kMaxSamplesPerTarget
                   << ",\"max_diagnostic_samples\":" << Limits::kMaxDiagnosticSamples
                   << ",\"max_unmatched_diagnostic_samples\":" << Limits::kMaxUnmatchedDiagnosticSamples
                   << ",\"max_rejected_diagnostic_samples\":" << Limits::kMaxRejectedDiagnosticSamples
                   << ",\"max_item_bytes\":" << Limits::kMaxItemBytes
                   << ",\"min_discovery_targets\":" << Limits::kMinDiscoveryTargets
                   << ",\"min_discovery_distinct_serials\":" << Limits::kMinDiscoveryTargets
                   << ",\"min_validated_targets\":" << Limits::kMinValidatedTargets
                   << ",\"min_validated_distinct_serials\":" << Limits::kMinValidatedTargets
                   << ",\"min_owners\":" << Limits::kMinOwners << ",\"skipped\":{";
            bool first = true;
            for (const auto &[reason, count] : evidence.skipped)
            {
                if (!first)
                    stream << ',';
                first = false;
                stream << '"' << EscapeJson(reason) << "\":" << count;
            }
            stream << "},\"candidates\":";
            WriteSerialCandidatesJson(stream, evidence.candidates);
            stream << ",\"confirmation_candidates\":";
            WriteSerialCandidatesJson(stream, evidence.confirmationCandidates);
            stream << ",\"samples\":[";
            for (size_t index = 0; index < evidence.samples.size(); ++index)
            {
                if (index)
                    stream << ',';
                const auto &sample = evidence.samples[index];
                stream << "{\"owner\":\"" << Hex(sample.owner) << "\",\"reference\":\"" << Hex(sample.reference)
                       << "\",\"target\":\"" << Hex(sample.target) << "\",\"item\":\"" << Hex(sample.item)
                       << "\",\"target_index\":" << sample.targetIndex << ",\"serial\":" << sample.serial
                       << ",\"status\":\"" << EscapeJson(sample.status) << '"'
                       << ",\"phase\":\"" << (sample.confirmation ? "confirmation" : "discovery") << '"'
                       << ",\"path\":\"" << EscapeJson(sample.path) << "\",\"matching_offsets\":[";
                for (size_t at = 0; at < sample.matchingOffsets.size(); ++at)
                {
                    if (at)
                        stream << ',';
                    stream << sample.matchingOffsets[at];
                }
                stream << "],\"item_bytes\":\"";
                constexpr char digits[] = "0123456789ABCDEF";
                for (const uint8_t byte : sample.itemBytes)
                    stream << digits[byte >> 4] << digits[byte & 15];
                stream << "\"}";
            }
            stream << "]}";
        }

        void WriteExternalRuntimeJson(std::ostream &stream, const RuntimeContext &context)
        {
            using decoding::DecodeSlot;
            const RuntimeBinding &binding = context.Binding();
            const auto descriptor = binding.decode.Describe();
            const bool namePool = binding.names.kind == NameContainerKind::Pool;
            const bool chunkedObjects = binding.objects.kind == ObjectContainerKind::Chunked;
            const bool supported = binding.IsValid() && descriptor.IsSupported(namePool, chunkedObjects);
            const auto *codec = binding.decode.nameText.BuiltinCodec();
            const auto &evidence = binding.decode.nameText.Evidence();
            const std::uint32_t required = descriptor.RequiredCustomSlots(namePool, chunkedObjects);

            stream << "{\"status\":\"" << (supported ? "supported" : "unsupported")
                   << "\",\"scope\":\"binding\",\"object_identity\":{\"serial_layout\":\""
                   << (binding.objects.itemSerialOffset < 0                 ? "unknown"
                       : binding.objectSerialEvidence.status == "validated" ? "weak-reference-validated"
                                                                            : "explicit")
                   << "\",\"item_serial_offset\":" << binding.objects.itemSerialOffset
                   << ",\"analysis\":";
            WriteObjectSerialEvidenceJson(stream, binding.objectSerialEvidence);
            stream << "},\"decoding\":{\"name_text\":{\"family\":\""
                   << (codec ? decoding::NameTextFamilyName(codec->Family) : "custom")
                   << "\",\"source\":\"" << EscapeJson(evidence.source) << "\",\"key\":";
            if (codec)
                stream << static_cast<unsigned int>(codec->Key);
            else
                stream << "null";
            stream << ",\"key_source\":\""
                   << (!codec ? "callback" : codec->RequiresLength()                          ? "length"
                                         : codec->Family == decoding::NameTextFamily::ByteXor ? "constant"
                                                                                              : "none")
                   << "\",\"analysis_validation\":";
            if (evidence.validation)
            {
                const auto &validation = *evidence.validation;
                stream << "{\"known_matches\":" << validation.knownMatches
                       << ",\"walked_entries\":" << validation.walkedEntries
                       << ",\"narrow_samples\":" << validation.narrowSamples
                       << ",\"wide_samples\":" << validation.wideSamples << '}';
            }
            else
                stream << "null";
            stream << "},\"custom_slots\":[";
            bool first = true;
            std::vector<std::pair<const char *, const char *>> unsupported;
            if (!binding.IsValid() || !descriptor.IsValid())
                unsupported.emplace_back("binding", "invalid-binding-or-decoding");
            if (!namePool && descriptor.nameText.RequiresLength())
                unsupported.emplace_back("nameText", "name-array-has-no-entry-length");
            for (std::uint8_t index = 0; index < static_cast<std::uint8_t>(DecodeSlot::Count); ++index)
            {
                const auto slot = static_cast<DecodeSlot>(index);
                if ((descriptor.customSlots & decoding::DecodeSlotBit(slot)) != 0)
                {
                    if (!first)
                        stream << ',';
                    first = false;
                    stream << '"' << decoding::DecodeSlotName(slot) << '"';
                }
                if ((required & decoding::DecodeSlotBit(slot)) != 0)
                    unsupported.emplace_back(decoding::DecodeSlotName(slot), "custom-decoder-not-exported");
            }
            stream << "]},\"capture_validation\":{\"objects\":"
                   << (binding.report.objectContainerValidated ? "true" : "false")
                   << ",\"names\":" << (binding.report.nameContainerValidated ? "true" : "false")
                   << ",\"semantics\":" << (binding.report.semanticValidationPassed ? "true" : "false")
                   << "},\"required_inputs\":[";
            first = true;
            for (const auto &[name, address] : {std::pair{"object_root", binding.objectRoot.address},
                                                std::pair{"name_root", binding.nameRoot.address}})
            {
                if (context.Module().Contains(address))
                    continue;
                if (!first)
                    stream << ',';
                first = false;
                stream << '"' << name << '"';
            }
            stream << "],\"unsupported\":[";
            first = true;
            for (const auto &[slot, reason] : unsupported)
            {
                if (!first)
                    stream << ',';
                first = false;
                stream << "{\"slot\":\"" << slot << "\",\"reason\":\"" << reason << "\"}";
            }
            stream << "]}";
        }

        void WriteStorageCapabilityJson(std::ostream &stream, const GenerationReport &report)
        {
            const auto countOf = [&](PropertyStorageKind kind)
            {
                const auto found = report.storageKinds.find(kind);
                return found == report.storageKinds.end() ? size_t{0} : found->second;
            };
            const size_t typedOpaque = countOf(PropertyStorageKind::TypedOpaque);
            const size_t partialContainers = countOf(PropertyStorageKind::PartialContainer);
            stream << "{\"internals_fully_expanded\":" << (typedOpaque == 0 && partialContainers == 0 ? "true" : "false")
                   << ",\"opaque_fields\":" << report.opaqueFields
                   << ",\"typed_opaque_fields\":" << typedOpaque
                   << ",\"partial_containers\":" << partialContainers
                   << ",\"runtime_value_evidence_bounded\":true}";
        }
    } // namespace

    void ManifestJson(std::ostream &stream, const RuntimeContext &context, const ReflectionIR &reflection,
                      const std::string &packageName, const ArtifactProvenance &provenance,
                      const GenerationReport &report, ParseStatus status,
                      const std::map<std::string, uintmax_t> &fileSizes)
    {
        const ReflectionStats &stats = reflection.stats;
        stream << "{\n";
        stream << "  \"schema_version\": 12,\n";
        stream << "  \"package\": \"" << EscapeJson(packageName) << "\",\n";
        stream << "  \"engine\": \"" << EscapeJson(context.Schema().identity.observedVersion) << "\",\n";
        stream << "  \"engine_version_range\": \"" << EscapeJson(context.Schema().identity.canonicalVersionRange) << "\",\n";
        stream << "  \"profile\": {\"id\":\""
               << EscapeJson(context.Schema().validation.profileId) << "\",\"label\":\""
               << EscapeJson(context.Schema().validation.profileLabel) << "\",\"version_range\":\""
               << EscapeJson(context.Schema().validation.profileVersionRange) << "\"},\n";
        stream << "  \"schema_identity\":";
        WriteSchemaIdentityJson(stream, context.Schema().identity);
        stream << ",\n";
        stream << "  \"status\": \"" << ParseStatusName(status) << "\",\n";
        stream << "  \"reflection_status\": \"" << ParseStatusName(reflection.status) << "\",\n";
        stream << "  \"sdk_status\": \"" << ParseStatusName(report.Status()) << "\",\n";
        stream << "  \"external_runtime\":";
        WriteExternalRuntimeJson(stream, context);
        stream << ",\n";
        stream << "  \"artifact_kind\": \"" << (status == ParseStatus::Partial ? "partial" : "complete") << "\",\n";
        stream << "  \"module\": \"" << EscapeJson(context.Module().name) << "\",\n";
        stream << "  \"provenance\":{\"producer_commit\":\"" << EscapeJson(provenance.producerCommit)
               << "\",\"producer_version\":\"" << EscapeJson(provenance.producerVersion)
               << "\",\"producer_worktree_at_configure\":\"" << EscapeJson(provenance.producerWorktree) << '"'
               << ",\"producer_identity_source\":\"cmake-configure\""
               << ",\"run_id\":\"" << EscapeJson(provenance.runId) << "\",\"target_pid\":" << provenance.targetPid
               << ",\"force_analysis_requested\":" << (provenance.forceAnalysisRequested ? "true" : "false")
               << ",\"object_root_source\":\"" << EscapeJson(context.Binding().objectRoot.source)
               << "\",\"name_root_source\":\"" << EscapeJson(context.Binding().nameRoot.source) << "\""
               << ",\"run_timestamp\":\"" << EscapeJson(provenance.runTimestamp) << "\""
               << ",\"address_space_generation\":" << provenance.addressSpaceGeneration
               << ",\"architecture\":\"" << module::ModuleArchitectureName(context.Module().architecture)
               << "\",\"pointer_width\":" << static_cast<unsigned int>(context.Module().pointerWidth)
               << ",\"module_base\":\"" << Hex(context.Module().base) << "\",\"module_end\":\"" << Hex(context.Module().end)
               << "\",\"module_identity\":\"mapped-segments; not a content hash\"},\n";
        stream << "  \"stats\": {\n";
        stream << "    \"object_slots\": " << stats.objectSlots << ",\n";
        stream << "    \"valid_objects\": " << stats.validObjects << ",\n";
        stream << "    \"parsed_types\": " << stats.parsedTypes << ",\n";
        stream << "    \"parsed_enums\": " << stats.parsedEnums << ",\n";
        stream << "    \"parsed_functions\": " << stats.parsedFunctions << ",\n";
        stream << "    \"parsed_properties\": " << stats.parsedProperties << ",\n";
        stream << "    \"unknown_properties\": " << stats.unknownProperties << ",\n";
        stream << "    \"unresolved_type_details\": " << stats.unresolvedTypeDetails << ",\n";
        stream << "    \"layout_conflicts\": " << stats.layoutConflicts << ",\n";
        stream << "    \"skipped_objects\": " << stats.skippedObjects << ",\n";
        stream << "    \"empty_object_slots\": " << stats.emptyObjectSlots << ",\n";
        stream << "    \"object_read_failures\": " << stats.objectReadFailures << ",\n";
        stream << "    \"class_name_read_failures\": " << stats.classNameReadFailures << ",\n";
        stream << "    \"skipped_class_default_objects\": " << stats.skippedClassDefaultObjects << ",\n";
        stream << "    \"skipped_incomplete_objects\": " << stats.skippedIncompleteObjects << ",\n";
        stream << "    \"object_diagnostic_samples_omitted\": " << stats.objectDiagnosticSamplesOmitted << ",\n";
        stream << "    \"failures\": " << stats.failures << ",\n";
        stream << "    \"enum_read_failures\": " << stats.enumReadFailures << ",\n";
        stream << "    \"identity_failures\": " << stats.identityFailures << ",\n";
        stream << "    \"unvisited_objects\": " << stats.unvisitedObjects << ",\n";
        stream << "    \"opaque_fields\": " << report.opaqueFields << ",\n";
        stream << "    \"omitted_fields\": " << report.omittedFields << ",\n";
        stream << "    \"sdk_layout_warnings\": " << report.layoutWarnings << ",\n";
        stream << "    \"sdk_layout_events\": " << report.layoutEvents << "\n";
        stream << "  },\n  \"storage_capabilities\":";
        WriteStorageCapabilityJson(stream, report);
        stream << ",\n  \"capture\":";
        WriteCaptureJson(stream, reflection.capture);
        stream << ",\n  \"artifact_sizes\":{";
        bool firstSize = true;
        for (const auto &[name, size] : fileSizes)
        {
            if (!firstSize)
                stream << ',';
            firstSize = false;
            stream << '"' << EscapeJson(name) << "\":" << size;
        }
        stream << "},\n  \"runtime_value_evidence\":";
        WriteRuntimeEvidenceJson(stream, reflection.runtimeEvidence, false);
        stream << '\n';
        stream << "}\n";
    }

    void DiagnosticsJson(std::ostream &stream, const RuntimeContext &context, const ReflectionIR &reflection,
                         const GenerationReport &report, ParseStatus status)
    {
        stream << "{\n  \"schema_version\": 12,\n  \"status\": \""
               << ParseStatusName(status) << "\",\n";
        stream << "  \"reflection_status\":\"" << ParseStatusName(reflection.status) << "\",\n";
        stream << "  \"sdk_status\":\"" << ParseStatusName(report.Status()) << "\",\n";
        stream << "  \"external_runtime\":";
        WriteExternalRuntimeJson(stream, context);
        stream << ",\n";
        stream << "  \"schema_identity\":";
        WriteSchemaIdentityJson(stream, context.Schema().identity);
        stream << ",\n";
        stream << "  \"summary\": {\"unknown_properties\": " << reflection.stats.unknownProperties
               << ", \"unresolved_type_details\": " << reflection.stats.unresolvedTypeDetails
               << ", \"layout_conflicts\": " << reflection.stats.layoutConflicts
               << ", \"skipped_objects\": " << reflection.stats.skippedObjects
               << ", \"empty_object_slots\": " << reflection.stats.emptyObjectSlots
               << ", \"object_read_failures\": " << reflection.stats.objectReadFailures
               << ", \"class_name_read_failures\": " << reflection.stats.classNameReadFailures
               << ", \"skipped_class_default_objects\": " << reflection.stats.skippedClassDefaultObjects
               << ", \"skipped_incomplete_objects\": " << reflection.stats.skippedIncompleteObjects
               << ", \"object_diagnostic_samples_omitted\": " << reflection.stats.objectDiagnosticSamplesOmitted
               << ", \"enum_read_failures\": " << reflection.stats.enumReadFailures
               << ", \"identity_failures\": " << reflection.stats.identityFailures
               << ", \"unvisited_objects\": " << reflection.stats.unvisitedObjects
               << ", \"opaque_fields\": " << report.opaqueFields << ", \"omitted_fields\": " << report.omittedFields
               << ", \"sdk_layout_warnings\": " << report.layoutWarnings
               << ", \"sdk_layout_events\": " << report.layoutEvents
               << ", \"failures\": " << reflection.stats.failures << "},\n";
        stream << "  \"capture\":";
        WriteCaptureJson(stream, reflection.capture);
        stream << ",\n  \"property_diagnostics\":";
        WritePropertyDiagnosticsJson(stream, reflection);
        stream << ",\n  \"storage_representation_counts\":{";
        bool firstStorage = true;
        for (const auto &[kind, count] : report.storageKinds)
        {
            if (!firstStorage)
                stream << ',';
            firstStorage = false;
            stream << '"' << PropertyStorageKindName(kind) << "\":" << count;
        }
        stream << '}';
        stream << ",\n  \"storage_capabilities\":";
        WriteStorageCapabilityJson(stream, report);
        stream << ",\n  \"opaque_fields_by_reason\":{";
        bool firstOpaqueReason = true;
        for (const auto &[reason, count] : report.opaqueReasons)
        {
            if (!firstOpaqueReason)
                stream << ',';
            firstOpaqueReason = false;
            stream << '"' << EscapeJson(reason) << "\":" << count;
        }
        stream << '}';
        stream << ",\n  \"opaque_cpp_representation_failures\":[";
        bool firstRepresentationFailure = true;
        for (const auto &[key, count] : report.cppRepresentationFailures)
        {
            if (!firstRepresentationFailure)
                stream << ',';
            firstRepresentationFailure = false;
            stream << "{\"reason\":\"" << EscapeJson(key.first) << "\",\"property_class\":\""
                   << EscapeJson(key.second) << "\",\"count\":" << count << '}';
        }
        stream << ']';
        constexpr size_t kOwnersPerScope = 64;
        constexpr size_t kEventsPerCategory = 8;
        std::map<std::string, size_t> eventsPerCategory;
        for (const auto &event : report.events)
        {
            if (eventsPerCategory[event.category] >= kEventsPerCategory)
                continue;
            ++eventsPerCategory[event.category];
        }
        std::set<uintptr_t> referencedOwners;
        {
            std::map<std::string, size_t> emitted;
            for (const auto &event : report.events)
            {
                if (emitted[event.category] >= kEventsPerCategory)
                    continue;
                ++emitted[event.category];
                referencedOwners.insert(event.ownerAddress);
            }
        }
        std::map<std::string, size_t> ownersPerScope;
        size_t ownersExported = 0;
        stream << ",\n  \"generation_owners\":[";
        bool firstOwner = true;
        for (const auto &[address, owner] : report.owners)
        {
            const bool referenced = referencedOwners.contains(address);
            if (!referenced && ownersPerScope[owner.scope] >= kOwnersPerScope)
                continue;
            ++ownersPerScope[owner.scope];
            ++ownersExported;
            if (!firstOwner)
                stream << ',';
            firstOwner = false;
            stream << "{\"address\":\"" << Hex(address)
                   << "\",\"scope\":\"" << EscapeJson(owner.scope) << '"'
                   << ",\"initial_cursor\":" << owner.initialCursor;
            if (address == 0)
                stream << ",\"full_name\":\"" << EscapeJson(owner.fullName) << '"';
            if (owner.superAddress != 0)
                stream << ",\"super_address\":\"" << Hex(owner.superAddress)
                       << "\",\"base_size\":" << owner.baseSize;
            stream << '}';
        }
        stream << "],\n  \"generation_owners_exports\":{\"total\":" << report.owners.size()
               << ",\"exported\":" << ownersExported
               << ",\"omitted\":" << (report.owners.size() - ownersExported)
               << ",\"samples_per_scope\":" << kOwnersPerScope
               << ",\"referenced_owners\":" << referencedOwners.size() << "},\n";
        size_t eventsExported = 0;
        for (const auto &[category, count] : eventsPerCategory)
            eventsExported += count;
        stream << "  \"generation_report\":{\"total\":" << report.layoutEvents
               << ",\"warnings\":" << report.layoutWarnings
               << ",\"records_exported\":" << eventsExported
               << ",\"records_omitted\":" << (report.events.size() - eventsExported)
               << ",\"samples_per_category\":" << kEventsPerCategory
               << ",\"record_encoding\":\"reflection-layout-issue-reference-or-emission-event\",\"counts_by_category\":{";
        bool firstCategory = true;
        for (const auto &[category, count] : report.counts)
        {
            if (!firstCategory)
                stream << ',';
            firstCategory = false;
            stream << '"' << EscapeJson(category) << "\":" << count;
        }
        stream << "},\"records\":[";
        std::map<std::string, size_t> emittedPerCategory;
        bool firstRecord = true;
        for (size_t index = 0; index < report.events.size(); ++index)
        {
            const auto &event = report.events[index];
            if (emittedPerCategory[event.category] >= kEventsPerCategory)
                continue;
            ++emittedPerCategory[event.category];
            if (!firstRecord)
                stream << ',';
            firstRecord = false;
            if (event.layoutIssueIndex)
            {
                stream << "{\"owner\":\"" << Hex(event.ownerAddress)
                       << "\",\"layout_issue_index\":" << *event.layoutIssueIndex << '}';
                continue;
            }
            stream << "{\"severity\":\"" << EscapeJson(event.severity)
                   << "\",\"category\":\"" << EscapeJson(event.category)
                   << "\",\"owner\":\"" << Hex(event.ownerAddress)
                   << "\",\"cursor_source\":\"" << EscapeJson(event.cursorSource)
                   << "\",\"emission_strategy\":\"" << EscapeJson(event.strategy) << '"';
            if (event.severity == "error")
                stream << ",\"message\":\"" << EscapeJson(event.message) << '"';
            if (event.property)
            {
                const auto &property = *event.property;
                stream << ",\"property\":\"" << Hex(property.address) << '"';
            }
            if (event.conflictingAddress != 0)
                stream << ",\"conflicting_address\":\"" << Hex(event.conflictingAddress) << '"';
            if (event.cursorSource != "layout-analysis")
                stream << ",\"cursor_before\":" << event.cursor;
            stream << '}';
        }
        constexpr size_t kOpaqueSamplesPerKind = 8;
        std::map<std::string, size_t> opaqueSamples;
        size_t opaqueExported = 0;
        std::map<std::string, size_t> opaqueKindCounts;
        for (const auto &field : report.opaqueDetails)
            ++opaqueKindCounts[field.reason + ":" + field.property->reflectedClass];
        stream << "]},\n  \"opaque_fields_by_kind\":{";
        bool firstOpaqueKind = true;
        for (const auto &[kind, count] : opaqueKindCounts)
        {
            if (!firstOpaqueKind)
                stream << ',';
            firstOpaqueKind = false;
            stream << '"' << EscapeJson(kind) << "\":" << count;
        }
        stream << "},\n  \"opaque_fields\":[";
        bool firstOpaque = true;
        for (size_t index = 0; index < report.opaqueDetails.size(); ++index)
        {
            const auto &field = report.opaqueDetails[index];
            const std::string kind = field.reason + ":" + field.property->reflectedClass;
            if (opaqueSamples[kind]++ >= kOpaqueSamplesPerKind)
                continue;
            ++opaqueExported;
            if (!firstOpaque)
                stream << ',';
            firstOpaque = false;
            const auto &property = *field.property;
            const auto &reason = report.fields.at(property.address).type.failureReason;
            stream << "{\"owner\":\"" << Hex(field.ownerAddress) << "\",\"property\":\"" << Hex(property.address)
                   << "\",\"reason\":\"" << EscapeJson(field.reason) << '"';
            if (!reason.empty() && reason != "internals-not-expanded" && reason != "container-internals-not-expanded")
            {
                stream << ",\"failure_path\":\"" << EscapeJson(field.failurePath)
                       << "\",\"failure_node\":";
                if (field.failureNode)
                    stream << '"' << Hex(field.failureNode->metadataAddress) << '"';
                else
                    stream << "null";
            }
            stream << '}';
        }
        stream << "],\n  \"opaque_fields_exports\":{\"total\":" << report.opaqueDetails.size()
               << ",\"exported\":" << opaqueExported
               << ",\"omitted\":" << (report.opaqueDetails.size() - opaqueExported)
               << ",\"samples_per_kind\":" << kOpaqueSamplesPerKind << "},\n";
        stream << "  \"reflection_evidence\":{\"index\":\"reflection.json\",\"records\":\"reflection.json shards[] entries; each shard holds types/functions/enums\",\"owner_join_key\":\"types/functions.address\",\"property_join_key\":\"address\",\"generation_types\":\"property.generation.type_id -> generation_types.id in reflection.json\",\"layout_issues\":\"owner.layout_analysis.issues[layout_issue_index]\",\"delegate_signatures\":\"reflection.json/delegate_signatures\",\"container_storage\":\"reflection.json/container_storage_evidence\",\"runtime_values\":\"reflection.json/runtime_value_evidence\"}";
        stream << ",\n  \"runtime_value_evidence\":";
        WriteRuntimeEvidenceJson(stream, reflection.runtimeEvidence, false);
        stream << ",\n";
        constexpr size_t kDiagnosticsPerPrefix = 8;
        std::map<std::string, size_t> diagnosticsByPrefix;
        for (const auto &message : reflection.diagnostics)
            ++diagnosticsByPrefix[message.substr(0, message.find_first_of(": ="))];
        stream << "  \"diagnostic_summary\":{";
        bool firstDiagnostic = true;
        for (const auto &[prefix, count] : diagnosticsByPrefix)
        {
            if (!firstDiagnostic)
                stream << ',';
            firstDiagnostic = false;
            stream << '"' << EscapeJson(prefix) << "\":" << count;
        }
        stream << "},\n  \"diagnostics\": [";
        std::map<std::string, size_t> diagnosticsEmitted;
        bool firstDiagnosticRecord = true;
        for (const auto &message : reflection.diagnostics)
        {
            const std::string prefix = message.substr(0, message.find_first_of(": ="));
            if (diagnosticsEmitted[prefix]++ >= kDiagnosticsPerPrefix)
                continue;
            if (!firstDiagnosticRecord)
                stream << ',';
            firstDiagnosticRecord = false;
            stream << "\"" << EscapeJson(message) << "\"";
        }
        stream << "],\n  \"diagnostics_exports\":{\"total\":" << reflection.diagnostics.size()
               << ",\"samples_per_prefix\":" << kDiagnosticsPerPrefix << "},\n";
        constexpr size_t kConflictsPerKind = 8;
        std::map<std::string, size_t> conflictSamples;
        size_t conflictsExported = 0;
        size_t conflictsTotal = 0;
        stream << "  \"type_conflicts\": [\n";
        size_t conflictCount = 0;
        for (const TypeIR &type : reflection.types)
        {
            for (const std::string &conflict : type.layoutConflicts)
            {
                ++conflictsTotal;
                if (conflictSamples["type"]++ >= kConflictsPerKind)
                    continue;
                ++conflictsExported;
                if (conflictCount++ != 0)
                    stream << ",\n";
                stream << "    {\"type\":\"" << EscapeJson(type.fullName) << "\",\"address\":\"" << Hex(type.address)
                       << "\",\"message\":\""
                       << EscapeJson(conflict) << "\"}";
            }
        }
        stream << "\n  ],\n  \"function_conflicts\": [\n";
        conflictCount = 0;
        for (const auto &[address, function] : reflection.functions)
        {
            for (const std::string &conflict : function.layoutConflicts)
            {
                ++conflictsTotal;
                if (conflictSamples["function"]++ >= kConflictsPerKind)
                    continue;
                ++conflictsExported;
                if (conflictCount++ != 0)
                    stream << ",\n";
                stream << "    {\"function\":\"" << EscapeJson(function.fullName) << "\",\"address\":\"" << Hex(address)
                       << "\",\"message\":\"" << EscapeJson(conflict) << "\"}";
            }
        }
        stream << "\n  ],\n  \"enum_conflicts\": [\n";
        conflictCount = 0;
        size_t enumConflictsSeen = 0;
        for (const auto &enumeration : reflection.enums)
        {
            for (const auto &message : enumeration.diagnostics)
            {
                ++conflictsTotal;
                if (enumConflictsSeen++ >= kConflictsPerKind)
                    continue;
                ++conflictsExported;
                if (conflictCount++ != 0)
                    stream << ",\n";
                stream << "    {\"enum\":\"" << EscapeJson(enumeration.fullName) << "\",\"address\":\""
                       << Hex(enumeration.address) << "\",\"message\":\"" << EscapeJson(message) << "\"}";
            }
        }
        stream << "\n  ],\n  \"conflict_exports\":{\"total\":" << conflictsTotal
               << ",\"exported\":" << conflictsExported
               << ",\"omitted\":" << (conflictsTotal - conflictsExported)
               << ",\"samples_per_kind\":" << kConflictsPerKind << "}\n}\n";
    }

    void RuntimeJson(std::ostream &stream, const RuntimeContext &context)
    {
        const RuntimeBinding &binding = context.Binding();
        const EngineSchema &schema = context.Schema();
        stream << "{\n  \"schema_version\": 8,\n";
        stream << "  \"external_runtime\":";
        WriteExternalRuntimeJson(stream, context);
        stream << ",\n";
        stream << "  \"engine\": \"" << EscapeJson(schema.identity.observedVersion) << "\",\n";
        stream << "  \"engine_version_range\": \"" << EscapeJson(schema.identity.canonicalVersionRange) << "\",\n";
        stream << "  \"profile\": {\"id\":\"" << EscapeJson(schema.validation.profileId)
               << "\",\"label\":\"" << EscapeJson(schema.validation.profileLabel)
               << "\",\"version_range\":\"" << EscapeJson(schema.validation.profileVersionRange)
               << "\",\"layout\":\"" << SchemaLayoutVariantName(schema.layout) << "\"},\n";
        stream << "  \"schema_identity\":";
        WriteSchemaIdentityJson(stream, schema.identity);
        stream << ",\n";
        stream << "  \"feature_evidence\": {\"observed_large_world_coordinates\":"
               << (schema.features.largeWorldCoordinates ? "true" : "false")
               << ",\"profile_expected_large_world_coordinates\":"
               << (schema.profileFeatures.largeWorldCoordinates ? "true" : "false")
               << ",\"observed_owner_encoding\":\""
               << (schema.features.fFieldOwnerEncoding == ::nextdumper::ue::FFieldOwnerEncoding::TaggedPointer
                       ? "tagged-pointer"
                       : "explicit-discriminator")
               << "\",\"profile_expected_owner_encoding\":\""
               << (schema.profileFeatures.fFieldOwnerEncoding == ::nextdumper::ue::FFieldOwnerEncoding::TaggedPointer
                       ? "tagged-pointer"
                       : "explicit-discriminator")
               << "\",\"use_fproperty\":" << (schema.features.useFProperty ? "true" : "false")
               << ",\"use_name_pool\":"
               << (binding.names.kind == NameContainerKind::Pool ? "true" : "false")
               << ",\"case_preserving_name\":" << (schema.features.casePreservingName ? "true" : "false")
               << ",\"outline_number_name\":" << (schema.features.outlineNumberName ? "true" : "false")
               << ",\"observed_enum_tail\":\"" << EnumTailLayoutName(schema.features.enumTailLayout)
               << "\",\"profile_expected_enum_tail\":\"" << EnumTailLayoutName(schema.profileFeatures.enumTailLayout)
               << "\",\"optional_property_sample_count\":" << schema.optionalPropertySupport.sampleCount << "},\n";
        stream << "  \"module\": {\"name\":\"" << EscapeJson(context.Module().name)
               << "\",\"base\":\"" << Hex(context.Module().base) << "\",\"end\":\""
               << Hex(context.Module().end) << "\",\"architecture\":\""
               << module::ModuleArchitectureName(context.Module().architecture) << "\",\"pointer_width\":"
               << static_cast<int>(context.Module().pointerWidth) << "},\n";
        stream << "  \"binding\": {\n";
        stream << "    \"object_root\": \"" << Hex(binding.objectRoot.address) << "\",\n";
        stream << "    \"name_root\": \"" << Hex(binding.nameRoot.address) << "\",\n";
        stream << "    \"objects\": {\"kind\":\""
               << (binding.objects.kind == ObjectContainerKind::Chunked ? "chunked" : "fixed")
               << "\",\"objects_offset\":" << binding.objects.objectsOffset
               << ",\"num_elements_offset\":" << binding.objects.numElementsOffset
               << ",\"max_elements_offset\":" << binding.objects.maxElementsOffset
               << ",\"num_chunks_offset\":" << binding.objects.numChunksOffset
               << ",\"max_chunks_offset\":" << binding.objects.maxChunksOffset
               << ",\"elements_per_chunk\":" << binding.objects.elementsPerChunk
               << ",\"item_object_offset\":" << binding.objects.itemObjectOffset
               << ",\"item_stride\":" << binding.objects.itemStride
               << ",\"packed_pointers\":" << (binding.objects.packedPointers ? "true" : "false")
               << ",\"item_index_offset\":" << binding.objects.itemIndexOffset
               << ",\"item_serial_offset\":" << binding.objects.itemSerialOffset << "},\n";
        stream << "    \"names\": {\"kind\":\""
               << (binding.names.kind == NameContainerKind::Pool ? "pool" : "array") << "\"";
        if (binding.names.kind == NameContainerKind::Pool)
        {
            stream << ",\"blocks_offset\":" << binding.names.pool.blocksOffset
                   << ",\"current_block_from_blocks\":";
            if (binding.names.pool.currentBlockFromBlocks)
                stream << *binding.names.pool.currentBlockFromBlocks;
            else
                stream << "null";
            stream << ",\"byte_cursor_from_blocks\":";
            if (binding.names.pool.byteCursorFromBlocks)
                stream << *binding.names.pool.byteCursorFromBlocks;
            else
                stream << "null";
            stream << ",\"blocks_bit\":" << binding.names.pool.blocksBit
                   << ",\"entry_stride\":" << binding.names.pool.entryStride
                   << ",\"entry_header_offset\":" << binding.names.pool.entryHeaderOffset
                   << ",\"entry_string_offset\":" << binding.names.pool.entryStringOffset
                   << ",\"entry_length_shift\":" << binding.names.pool.entryLengthShift
                   << ",\"entry_wide_mask\":" << binding.names.pool.entryWideMask;
        }
        else
        {
            stream << ",\"chunks_offset\":" << binding.names.array.chunksOffset
                   << ",\"elements_per_chunk\":" << binding.names.array.elementsPerChunk
                   << ",\"entry_index_offset\":" << binding.names.array.entryIndexOffset
                   << ",\"entry_string_offset\":" << binding.names.array.entryStringOffset;
        }
        stream << "}\n  },\n  \"schema\": {\n";
        stream << "    \"uobject\": {\"vtable\":" << schema.uobject.vtable
               << ",\"flags\":" << schema.uobject.flags
               << ",\"internal_index\":" << schema.uobject.internalIndex
               << ",\"class\":" << schema.uobject.classPointer
               << ",\"name\":" << schema.uobject.name << ",\"outer\":" << schema.uobject.outer << "},\n";
        stream << "    \"fname\": {\"comparison_index\":" << schema.fname.comparisonIndex
               << ",\"number\":" << schema.fname.number
               << ",\"display_index\":" << schema.fname.displayIndex
               << ",\"size\":" << schema.fname.size
               << ",\"number_layout\":\""
               << (schema.fname.numberLayout == FNameNumberLayout::Outlined ? "outlined" : "inline")
               << "\",\"display_layout\":\""
               << (schema.fname.displayLayout == FNameDisplayLayout::BeforeNumber
                       ? "before-number"
                   : schema.fname.displayLayout == FNameDisplayLayout::AfterNumber ? "after-number"
                                                                                   : "none")
               << "\"},\n";
        stream << "    \"ffield\": {\"vtable\":" << schema.ffield.vtable
               << ",\"class\":" << schema.ffield.classPointer
               << ",\"owner\":" << schema.ffield.owner << ",\"next\":" << schema.ffield.next
               << ",\"name\":" << schema.ffield.name
               << ",\"editor_only_metadata\":" << schema.ffield.editorOnlyMetadata
               << ",\"owner_encoding\":\"" << (schema.features.fFieldOwnerEncoding == ::nextdumper::ue::FFieldOwnerEncoding::TaggedPointer ? "tagged-pointer" : "explicit-discriminator") << "\"},\n";
        stream << "    \"ffield_class\": {\"name\":" << schema.ffieldClass.name
               << ",\"id\":" << schema.ffieldClass.id
               << ",\"cast_flags\":" << schema.ffieldClass.castFlags
               << ",\"class_flags\":" << schema.ffieldClass.classFlags
               << ",\"super_class\":" << schema.ffieldClass.superClass << "},\n";
        stream << "    \"ufield\": {\"next\":" << schema.ufield.next << "},\n";
        stream << "    \"ustruct\": {\"super\":" << schema.ustruct.superStruct
               << ",\"children\":" << schema.ustruct.children
               << ",\"child_properties\":" << schema.ustruct.childProperties
               << ",\"size\":" << schema.ustruct.propertiesSizeOffset
               << ",\"min_alignment\":" << schema.ustruct.minAlignment
               << ",\"min_alignment_width\":" << schema.ustruct.minAlignmentWidth
               << ",\"min_alignment_state\":\"" << SchemaCapabilityStateName(schema.ustruct.minAlignmentState) << "\""
               << ",\"struct_base_chain\":" << schema.ustruct.structBaseChain
               << ",\"struct_base_chain_state\":\"" << SchemaCapabilityStateName(schema.ustruct.structBaseChainState) << "\""
               << ",\"tail\":" << schema.ustruct.tail << "},\n";
        stream << "    \"uclass\": {\"cast_flags\":" << schema.uclass.castFlags
               << ",\"class_default_object\":" << schema.uclass.classDefaultObject
               << ",\"implemented_interfaces\":" << schema.uclass.implementedInterfaces << "},\n";
        stream << "    \"property\": {\"array_dim\":" << schema.property.arrayDim
               << ",\"element_size\":" << schema.property.elementSize
               << ",\"flags\":" << schema.property.propertyFlags
               << ",\"offset_internal\":" << schema.property.offsetInternal
               << ",\"tail_padding\":" << schema.property.tailPadding
               << ",\"base_size\":" << schema.property.baseSize << "},\n";
        stream << "    \"property_tail\": {\"layout\":\""
               << (schema.features.propertyTailLayout == ::nextdumper::ue::PropertyTailLayout::UProperty ? "uproperty" : schema.features.propertyTailLayout == ::nextdumper::ue::PropertyTailLayout::RepNotifyBeforeLinks ? "repnotify-before-links"
                                                                                                                     : schema.features.propertyTailLayout == ::nextdumper::ue::PropertyTailLayout::LinksBeforeRepNotify   ? "links-before-repnotify"
                                                                                                                                                                                                                          : "unknown")
               << "\",\"rep_notify\":" << schema.property.repNotify
               << ",\"property_links\":" << schema.property.propertyLinks
               << ",\"property_links_end\":" << schema.property.propertyLinksEnd
               << ",\"subtype_start\":" << schema.property.subtypeStart
               << ",\"samples\":" << schema.propertyTail.samples
               << ",\"valid_samples\":" << schema.propertyTail.validSamples
               << ",\"valid_owners\":" << schema.propertyTail.validOwners
               << ",\"rep_notify_hits\":" << schema.propertyTail.repNotifyHits
               << ",\"link_pointer_hits\":" << schema.propertyTail.linkPointerHits
               << ",\"exceptions\":[";
        for (size_t index = 0; index < schema.propertyTail.exceptions.size(); ++index)
        {
            const auto &exception = schema.propertyTail.exceptions[index];
            if (index != 0)
                stream << ",";
            stream << "{\"owner\":\"" << EscapeJson(exception.owner)
                   << "\",\"property\":\"" << EscapeJson(exception.propertyName)
                   << "\",\"address\":\"" << Hex(exception.address)
                   << "\",\"link\":" << exception.linkIndex
                   << ",\"raw_value\":\"" << Hex(exception.rawValue)
                   << "\",\"reason\":\"" << EscapeJson(exception.reason) << "\"}";
        }
        stream << "]},\n";
        stream << "    \"property_subtypes\": {\"bool_base\":" << schema.propertySubtypes.boolBase
               << ",\"byte_enum\":" << schema.propertySubtypes.byteEnum
               << ",\"object_class\":" << schema.propertySubtypes.objectClass
               << ",\"interface_class\":" << schema.propertySubtypes.interfaceClass
               << ",\"class_meta_class\":" << schema.propertySubtypes.classMetaClass
               << ",\"struct_type\":" << schema.propertySubtypes.structType
               << ",\"array_inner\":" << schema.propertySubtypes.arrayInner
               << ",\"set_element\":" << schema.propertySubtypes.setElement
               << ",\"map_base\":" << schema.propertySubtypes.mapBase
               << ",\"enum_base\":" << schema.propertySubtypes.enumBase
               << ",\"delegate_signature\":" << schema.propertySubtypes.delegateSignature
               << ",\"field_path_class\":" << schema.propertySubtypes.fieldPathClass
               << ",\"optional_value\":" << schema.propertySubtypes.optionalValue << "},\n";
        stream << "    \"optional_property_support\": {\"present_in_profile\":"
               << (schema.optionalPropertySupport.presentInProfile ? "true" : "false")
               << ",\"sample_count\":" << schema.optionalPropertySupport.sampleCount
               << ",\"independent_owner_count\":" << schema.optionalPropertySupport.independentOwnerCount
               << ",\"selected_offset\":" << schema.optionalPropertySupport.selectedOffset
               << ",\"confidence\":\"" << EscapeJson(schema.optionalPropertySupport.confidence)
               << "\",\"source\":\"" << EscapeJson(schema.optionalPropertySupport.source)
               << "\",\"reason\":\"" << EscapeJson(schema.optionalPropertySupport.reason) << "\"},\n";
        stream << "    \"ufunction\": {\"flags\":" << schema.ufunction.functionFlags
               << ",\"num_params\":" << schema.ufunction.numParams
               << ",\"param_size\":" << schema.ufunction.paramSize
               << ",\"return_value_offset\":" << schema.ufunction.returnValueOffset
               << ",\"native_function\":" << schema.ufunction.nativeFunction << "},\n";
        stream << "    \"uenum\": {\"names\":" << schema.uenum.names
               << ",\"underlying_type\":" << schema.uenum.underlyingType
               << ",\"cpp_form\":" << schema.uenum.cppForm << ",\"flags\":" << schema.uenum.flags
               << ",\"package\":" << schema.uenum.enumPackage
               << ",\"cpp_form_is_byte\":" << (schema.features.enumCppFormIsByte ? "true" : "false")
               << ",\"flags_is_byte\":" << (schema.features.enumFlagsIsByte ? "true" : "false") << "}\n";
        stream << "  }";

        stream << "\n}\n";
    }

    void ReflectionIndexJson(std::ostream &stream, const RuntimeContext &context, const ReflectionIR &reflection,
                             const ReflectionPartition &partition, const GenerationReport &report)
    {
        const auto &validation = context.Schema().validation;
        WriteReflectionIndexJson(stream, reflection, {context.Schema().identity.observedVersion, validation.profileId, validation.profileLabel, validation.profileVersionRange, &context.Schema().identity}, partition, &report.fields);
    }

    void ReflectionShardJson(std::ostream &stream, const ReflectionIR &reflection,
                             const ReflectionPartition::Shard &shard,
                             const GenerationReport &report, const CppSymbols &symbols)
    {
        WriteReflectionShardJson(stream, reflection, shard, &report.fields, &symbols);
    }

} // namespace nextdumper::generation::detail
