#include "nextdumper/analysis/AnalysisSession.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "nextdumper/analysis/CodeRanges.hpp"
#include "nextdumper/analysis/CodeWindow.hpp"
#include "nextdumper/analysis/FunctionIndex.hpp"
#include "nextdumper/analysis/ImageModel.hpp"
#include "nextdumper/analysis/InstructionDecoder.hpp"
#include "nextdumper/analysis/NameContractScanner.hpp"
#include "nextdumper/analysis/NameStoreScanner.hpp"
#include "nextdumper/analysis/ObjectContractScanner.hpp"
#include "nextdumper/common/Hex.hpp"

namespace nextdumper::analysis
{
    namespace
    {
        const char *ContractStateName(ContractState state)
        {
            switch (state)
            {
            case ContractState::Observed:
                return "observed";
            case ContractState::Validated:
                return "validated";
            case ContractState::Unsupported:
                return "unsupported";
            case ContractState::Ambiguous:
                return "ambiguous";
            }
            return "observed";
        }

        const char *NameKeySourceName(NameTextFamily family)
        {
            switch (family)
            {
            case NameTextFamily::Identity:
                return "none";
            case NameTextFamily::ByteXor:
                return "constant";
            case NameTextFamily::LengthSchedule:
                return "length";
            }
            return "unknown";
        }

        enum class ObjectWitnessRecheckFailure : uint8_t
        {
            None,
            ShapeMismatch,
            RootAddressInvalid,
            RootStorageReadFailed,
            RootStorageMismatch,
            RootCountReadFailed,
            RootCountMismatch,
            ObjectIndexOutOfRange,
            ChunkIndexInvalid,
            ChunkSlotAddressInvalid,
            ChunkPointerReadFailed,
            ChunkPointerNull,
            ItemAddressInvalid,
            ItemMismatch,
            IndexAddressInvalid,
            ObjectReadFailed,
            ObjectMismatch,
            InternalIndexReadFailed,
            InternalIndexMismatch,
            NameIdReadFailed,
            NameIdMismatch,
            VtableReadFailed,
            VtableNull,
            FunctionReadFailed,
            FunctionNull,
            FunctionNotExecutable,
        };

        const char *ObjectWitnessRecheckFailureName(ObjectWitnessRecheckFailure failure)
        {
            switch (failure)
            {
            case ObjectWitnessRecheckFailure::None:
                return "none";
            case ObjectWitnessRecheckFailure::ShapeMismatch:
                return "shape-mismatch";
            case ObjectWitnessRecheckFailure::RootAddressInvalid:
                return "root-address-invalid";
            case ObjectWitnessRecheckFailure::RootStorageReadFailed:
                return "root-storage-read-failed";
            case ObjectWitnessRecheckFailure::RootStorageMismatch:
                return "root-storage-mismatch";
            case ObjectWitnessRecheckFailure::RootCountReadFailed:
                return "root-count-read-failed";
            case ObjectWitnessRecheckFailure::RootCountMismatch:
                return "root-count-mismatch";
            case ObjectWitnessRecheckFailure::ObjectIndexOutOfRange:
                return "object-index-out-of-range";
            case ObjectWitnessRecheckFailure::ChunkIndexInvalid:
                return "chunk-index-invalid";
            case ObjectWitnessRecheckFailure::ChunkSlotAddressInvalid:
                return "chunk-slot-address-invalid";
            case ObjectWitnessRecheckFailure::ChunkPointerReadFailed:
                return "chunk-pointer-read-failed";
            case ObjectWitnessRecheckFailure::ChunkPointerNull:
                return "chunk-pointer-null";
            case ObjectWitnessRecheckFailure::ItemAddressInvalid:
                return "item-address-invalid";
            case ObjectWitnessRecheckFailure::ItemMismatch:
                return "item-mismatch";
            case ObjectWitnessRecheckFailure::IndexAddressInvalid:
                return "index-address-invalid";
            case ObjectWitnessRecheckFailure::ObjectReadFailed:
                return "object-read-failed";
            case ObjectWitnessRecheckFailure::ObjectMismatch:
                return "object-mismatch";
            case ObjectWitnessRecheckFailure::InternalIndexReadFailed:
                return "internal-index-read-failed";
            case ObjectWitnessRecheckFailure::InternalIndexMismatch:
                return "internal-index-mismatch";
            case ObjectWitnessRecheckFailure::NameIdReadFailed:
                return "name-id-read-failed";
            case ObjectWitnessRecheckFailure::NameIdMismatch:
                return "name-id-mismatch";
            case ObjectWitnessRecheckFailure::VtableReadFailed:
                return "vtable-read-failed";
            case ObjectWitnessRecheckFailure::VtableNull:
                return "vtable-null";
            case ObjectWitnessRecheckFailure::FunctionReadFailed:
                return "function-read-failed";
            case ObjectWitnessRecheckFailure::FunctionNull:
                return "function-null";
            case ObjectWitnessRecheckFailure::FunctionNotExecutable:
                return "function-not-executable";
            }
            return "unknown";
        }

        const char *NamePoolWitnessFreshFailureName(NamePoolWitnessFreshFailure failure)
        {
            switch (failure)
            {
            case NamePoolWitnessFreshFailure::None:
                return "none";
            case NamePoolWitnessFreshFailure::GenerationChanged:
                return "generation-changed";
            case NamePoolWitnessFreshFailure::RootRead:
                return "root-read";
            case NamePoolWitnessFreshFailure::RootMismatch:
                return "root-mismatch";
            case NamePoolWitnessFreshFailure::CountRead:
                return "count-read";
            case NamePoolWitnessFreshFailure::CountMismatch:
                return "count-mismatch";
            case NamePoolWitnessFreshFailure::ChunkIndex:
                return "chunk-index";
            case NamePoolWitnessFreshFailure::ChunkPointer:
                return "chunk-pointer";
            case NamePoolWitnessFreshFailure::Address:
                return "address";
            case NamePoolWitnessFreshFailure::ObjectIdentity:
                return "object-identity";
            case NamePoolWitnessFreshFailure::InternalIndex:
                return "internal-index";
            case NamePoolWitnessFreshFailure::Vtable:
                return "vtable";
            case NamePoolWitnessFreshFailure::Function:
                return "function";
            case NamePoolWitnessFreshFailure::NameId:
                return "name-id";
            case NamePoolWitnessFreshFailure::NameResolve:
                return "name-resolve";
            case NamePoolWitnessFreshFailure::ReadBudget:
                return "read-budget";
            }
            return "unknown";
        }

        const char *ProvisionalPoolCaptureStatusName(ProvisionalPoolCaptureStatus status)
        {
            switch (status)
            {
            case ProvisionalPoolCaptureStatus::NotAttempted:
                return "not-attempted";
            case ProvisionalPoolCaptureStatus::CandidateIncomplete:
                return "candidate-incomplete";
            case ProvisionalPoolCaptureStatus::NoBlockSnapshot:
                return "no-block-snapshot";
            case ProvisionalPoolCaptureStatus::BlockSlotAddressInvalid:
                return "block-slot-address-invalid";
            case ProvisionalPoolCaptureStatus::BlockPointerReadFailed:
                return "block-pointer-read-failed";
            case ProvisionalPoolCaptureStatus::BlockPointerMismatch:
                return "block-pointer-mismatch";
            case ProvisionalPoolCaptureStatus::BoundaryAddressInvalid:
                return "boundary-address-invalid";
            case ProvisionalPoolCaptureStatus::BoundaryReadFailed:
                return "boundary-read-failed";
            case ProvisionalPoolCaptureStatus::BoundaryMismatch:
                return "boundary-mismatch";
            case ProvisionalPoolCaptureStatus::ReadBudgetExhausted:
                return "read-budget-exhausted";
            case ProvisionalPoolCaptureStatus::CapturedWithoutBoundary:
                return "captured-without-boundary";
            case ProvisionalPoolCaptureStatus::AddressSpaceChanged:
                return "address-space-changed";
            case ProvisionalPoolCaptureStatus::Captured:
                return "captured";
            }
            return "unknown";
        }

        const char *NamePoolWideSearchStopName(NamePoolWideSearchStop stop)
        {
            switch (stop)
            {
            case NamePoolWideSearchStop::EnoughWideEntries:
                return "enough-distinct-wide-entries";
            case NamePoolWideSearchStop::ObjectStoreExhausted:
                return "object-store-exhausted";
            case NamePoolWideSearchStop::ObjectBudget:
                return "object-budget";
            case NamePoolWideSearchStop::ReadBudget:
                return "read-budget";
            case NamePoolWideSearchStop::GlobalReadBudget:
                return "global-read-budget";
            case NamePoolWideSearchStop::GenerationChanged:
                return "generation-changed";
            case NamePoolWideSearchStop::SnapshotUnconfirmed:
                return "snapshot-unconfirmed";
            case NamePoolWideSearchStop::NameContradiction:
                return "name-contradiction";
            case NamePoolWideSearchStop::SearchBudget:
                return "search-budget";
            }
            return "unknown";
        }

        std::string DiagnosticToken(std::string value);

        std::string ProvisionalCaptureDetail(const NameValidation &validation)
        {
            std::string detail = "contract=" + std::to_string(validation.ContractIndex) +
                                 " root=" + common::Hex(validation.Root) +
                                 " capture_status=" +
                                 ProvisionalPoolCaptureStatusName(validation.ProvisionalCaptureStatus) +
                                 " snapshot_present=" + std::to_string(validation.ProvisionalPool.has_value()) +
                                 " required_read_failed=" + std::to_string(validation.RequiredReadFailed) +
                                 " address_space_changed=" +
                                 std::to_string(validation.ProvisionalCaptureAddressSpaceChanged);
            if (!validation.Failure.empty())
                detail += " candidate_failure=" + DiagnosticToken(validation.Failure);
            if (validation.ProvisionalPool)
            {
                const auto &observation = *validation.ProvisionalPool;
                detail += " blocks=" + std::to_string(observation.Blocks.size()) +
                          " boundary_readable=" + std::to_string(observation.BoundaryReadable) +
                          " current_block=" + std::to_string(observation.CurrentBlock) +
                          " byte_cursor=" + std::to_string(observation.ByteCursor);
            }
            return detail;
        }

        std::string DiagnosticNameText(std::string_view text)
        {
            std::string output;
            constexpr size_t kMaxBytes = 48;
            constexpr char kHex[] = "0123456789ABCDEF";
            output.reserve(std::min(text.size(), kMaxBytes));
            for (const char rawCharacter : text)
            {
                if (output.size() >= kMaxBytes)
                    break;
                const auto character = static_cast<unsigned char>(rawCharacter);
                if (character >= 0x20 && character <= 0x7E && character != '|' && character != ';' &&
                    character != ',' && character != '=')
                    output.push_back(static_cast<char>(character));
                else
                {
                    if (output.size() + 3 > kMaxBytes)
                        break;
                    output.push_back('%');
                    output.push_back(kHex[character >> 4]);
                    output.push_back(kHex[character & 0x0F]);
                }
            }
            return output.empty() ? "empty" : output;
        }

        std::string NamePoolNearMissDetail(const NamePoolWitnessNearMiss &candidate, bool includeNameSamples = true)
        {
            std::string rejectedGates;
            const auto appendGate = [&](NamePoolWitnessRejectGate gate, std::string_view name)
            {
                if ((candidate.RejectGateMask & static_cast<uint32_t>(gate)) == 0)
                    return;
                if (!rejectedGates.empty())
                    rejectedGates += "|";
                rejectedGates += name;
            };
            appendGate(NamePoolWitnessRejectGate::ResolvedCoverage, "resolved");
            appendGate(NamePoolWitnessRejectGate::UniqueNames, "unique");
            appendGate(NamePoolWitnessRejectGate::BlockCoverage, "blocks");
            appendGate(NamePoolWitnessRejectGate::NarrowEntries, "narrow");
            appendGate(NamePoolWitnessRejectGate::WideEntries, "wide");
            appendGate(NamePoolWitnessRejectGate::IndependentAnchor, "anchor");
            appendGate(NamePoolWitnessRejectGate::InternalIndexAlias, "index-alias");
            appendGate(NamePoolWitnessRejectGate::SupplementalNameContradiction, "supplemental-name");
            std::string nameSamples;
            if (includeNameSamples)
            {
                for (const NamePoolWitnessNameSample &sample : candidate.NameSamples)
                {
                    if (!nameSamples.empty())
                        nameSamples += ";";
                    nameSamples += std::to_string(sample.ObjectIndex) + ":" + std::to_string(sample.RawNameIndex) +
                                   ":b" + std::to_string(sample.Block) + ":" + (sample.Wide ? "w:" : "n:") +
                                   DiagnosticNameText(sample.Text);
                }
            }
            return "contract=" + std::to_string(candidate.ContractIndex) +
                   " root=" + common::Hex(candidate.Root) +
                   " object_root=" + common::Hex(candidate.ObjectRoot) +
                   " stride=" + std::to_string(candidate.EntryStride) +
                   " header_offset=" + std::to_string(candidate.EntryHeaderOffset) +
                   " string_offset=" + std::to_string(candidate.EntryStringOffset) +
                   " length_shift=" + std::to_string(candidate.EntryLengthShift) +
                   " blocks_bit=" + std::to_string(candidate.BlocksBit) +
                   " wide_mask=" + std::to_string(candidate.WideMask) +
                   " decoder_family=" +
                   std::string(NameTextFamilyName(static_cast<NameTextFamily>(candidate.DecoderFamily))) +
                   " decoder_key=" + std::to_string(candidate.DecoderKey) +
                   " name_offset=" + std::to_string(candidate.UObjectNameOffset) +
                   " objects_tested=" + std::to_string(candidate.ObjectsTested) +
                   " field_read_failures=" + std::to_string(candidate.NameFieldReadFailures) +
                   " invalid_name_ids=" + std::to_string(candidate.InvalidNameIds) +
                   " name_id_resolve_failures=" + std::to_string(candidate.NameIdResolveFailures) +
                   " resolve_block_boundary=" + std::to_string(candidate.ResolveBlockOrBoundaryFailures) +
                   " resolve_block_pointer=" + std::to_string(candidate.ResolveBlockPointerFailures) +
                   " resolve_entry_address=" + std::to_string(candidate.ResolveEntryAddressFailures) +
                   " resolve_header_read=" + std::to_string(candidate.ResolveHeaderReadFailures) +
                   " resolve_entry_bounds=" + std::to_string(candidate.ResolveEntryBoundsFailures) +
                   " resolve_text_address=" + std::to_string(candidate.ResolveTextAddressFailures) +
                   " resolve_text_decode=" + std::to_string(candidate.ResolveTextReadOrDecodeFailures) +
                   " resolve_wide_validation=" + std::to_string(candidate.ResolveWideTextValidationFailures) +
                   " resolve_narrow_validation=" + std::to_string(candidate.ResolveNarrowTextValidationFailures) +
                   " names_resolved=" + std::to_string(candidate.NamesResolved) +
                   "/" + std::to_string(candidate.ObjectsTested) +
                   " unique_names=" + std::to_string(candidate.UniqueNames) + "/" +
                   std::to_string(candidate.MinimumUniqueNames) +
                   " blocks=" + std::to_string(candidate.BlocksWitnessed) + "/2" +
                   " narrow_entry_sites=" + std::to_string(candidate.NarrowEntries) + "/2" +
                   " wide_entry_sites=" + std::to_string(candidate.WideEntries) + "/2" +
                   " detailed_samples=" + std::to_string(candidate.SampledObjects) +
                   " detailed_unique_names=" + std::to_string(candidate.SampledUniqueNames) +
                   " detailed_blocks=" + std::to_string(candidate.SampledBlocks) +
                   " detailed_narrow_entries=" + std::to_string(candidate.SampledNarrowEntries) +
                   " detailed_wide_entries=" + std::to_string(candidate.SampledWideEntries) +
                   " object_known_name_anchors=" + std::to_string(candidate.KnownNames) +
                   " known_name_samples=" +
                   (candidate.KnownNamesPreview.empty() ? std::string("none") : candidate.KnownNamesPreview) +
                   " narrow_prefix_headers=" + std::to_string(candidate.NarrowPrefixHeadersTested) +
                   " prefix_compatible=" + std::to_string(candidate.NarrowPrefixHeadersCompatible) +
                   " wide_mask_unique_from_prefix=" +
                   std::to_string(candidate.WideMaskUniquelyAnchoredByPrefix) +
                   " index_aliases=" + std::to_string(candidate.InternalIndexAliases) + "/" +
                   std::to_string(candidate.InternalIndexAliasLimit) +
                   " fresh_attempted=" + std::to_string(candidate.FreshConfirmationAttempted) +
                   " fresh_confirmed=" + std::to_string(candidate.FreshConfirmed) +
                   " fresh_failure=" + NamePoolWitnessFreshFailureName(candidate.FreshFailure) +
                   (includeNameSamples
                        ? " decoded_name_samples=" +
                              (nameSamples.empty() ? std::string("none") : nameSamples)
                        : std::string()) +
                   " reject_gates=" + (rejectedGates.empty() ? std::string("none") : rejectedGates);
        }

        std::string NamePoolWideSearchDetail(const NamePoolWideSearchDiagnostics &search)
        {
            std::string addedObjects;
            for (const NamePoolObjectWitness &sample : search.AddedObjects)
            {
                if (!addedObjects.empty())
                    addedObjects += ";";
                addedObjects += "index:" + std::to_string(sample.ObjectIndex) +
                                ",object:" + common::Hex(sample.Object) +
                                ",name_id:" + std::to_string(sample.RawNameIndex) +
                                ",block:" + std::to_string(sample.Block) +
                                ",entry:" + common::Hex(sample.Entry);
            }
            const char *evidence = search.Stop == NamePoolWideSearchStop::EnoughWideEntries
                                       ? "found-pending-fresh-validation"
                                   : search.Stop == NamePoolWideSearchStop::NameContradiction ? "contradicted"
                                                                                              : "unknown";
            return "contract=" + std::to_string(search.ContractIndex) +
                   " root=" + common::Hex(search.Root) +
                   " object_root=" + common::Hex(search.ObjectRoot) +
                   " name_offset=" + std::to_string(search.UObjectNameOffset) +
                   " stride=" + std::to_string(search.Fields.EntryStride) +
                   " header_offset=" + std::to_string(search.Fields.HeaderOffset) +
                   " string_offset=" + std::to_string(search.Fields.StringOffset) +
                   " length_shift=" + std::to_string(search.Fields.LengthShift) +
                   " blocks_bit=" + std::to_string(search.Fields.BlocksBit) +
                   " wide_mask=" + std::to_string(search.Fields.WideMask) +
                   " original_objects=" + std::to_string(search.OriginalObjects) +
                   " object_count=" + std::to_string(search.ObjectCount) +
                   " slots_scanned=" + std::to_string(search.SlotsScanned) +
                   " objects_checked=" + std::to_string(search.ObjectsChecked) +
                   " empty_slots=" + std::to_string(search.EmptySlots) +
                   " original_objects_skipped=" + std::to_string(search.OriginalObjectsSkipped) +
                   " rejected_objects=" + std::to_string(search.RejectedObjects) +
                   " unknown_reads=" + std::to_string(search.UnknownReads) +
                   " read_failures=" + std::to_string(search.ReadFailures) +
                   " names_resolved=" + std::to_string(search.NamesResolved) +
                   " unsupported_entries=" + std::to_string(search.UnsupportedEntries) +
                   " object_budget=" + std::to_string(search.ObjectBudget) +
                   " read_operations=" + std::to_string(search.ReadOperations) +
                   " read_budget=" + std::to_string(search.ReadBudget) +
                   " total_object_budget=" + std::to_string(search.TotalObjectBudget) +
                   " total_read_budget=" + std::to_string(search.TotalReadBudget) +
                   " search_budget=" + std::to_string(search.SearchBudget) +
                   " wide_before=" + std::to_string(search.WideEntriesBefore) +
                   " wide_after=" + std::to_string(search.WideEntriesAfter) +
                   " added_objects=" + std::to_string(search.AddedObjects.size()) +
                   " stop=" + NamePoolWideSearchStopName(search.Stop) +
                   " width_evidence=" + evidence +
                   " snapshot_changed=" + std::to_string(search.SnapshotChanged) +
                   " contradicting_object=" + std::to_string(search.ContradictingObjectIndex) +
                   " contradicting_name_id=" + std::to_string(search.ContradictingNameIndex) +
                   " contradiction=" + (search.ContradictionReason.empty() ? "none" : search.ContradictionReason) +
                   " wide_object_entries=" + (addedObjects.empty() ? "none" : addedObjects);
        }

        std::string NamePoolProvisionalDetail(const NameValidation &validation)
        {
            if (!validation.ProvisionalPool)
                return "contract=" + std::to_string(validation.ContractIndex) + " snapshot=missing capture_status=" +
                       ProvisionalPoolCaptureStatusName(validation.ProvisionalCaptureStatus) +
                       " required_read_failed=" + std::to_string(validation.RequiredReadFailed);
            const NameValidation::PoolObservation &observation = *validation.ProvisionalPool;
            std::string entryStrides;
            for (const int32_t stride : observation.EntryStrides)
            {
                if (!entryStrides.empty())
                    entryStrides += ",";
                entryStrides += std::to_string(stride);
            }
            std::string knownNarrowPrefix;
            for (const NamePoolNarrowPrefixWitness &prefix : observation.KnownNarrowPrefix)
            {
                if (!knownNarrowPrefix.empty())
                    knownNarrowPrefix += ";";
                knownNarrowPrefix += std::to_string(prefix.EntryOffset) + ":" +
                                     std::to_string(prefix.Header) + ":" + DiagnosticNameText(prefix.Text);
            }
            return "contract=" + std::to_string(validation.ContractIndex) +
                   " capture_status=" + ProvisionalPoolCaptureStatusName(validation.ProvisionalCaptureStatus) +
                   " address_space_changed=" +
                   std::to_string(validation.ProvisionalCaptureAddressSpaceChanged) +
                   " root=" + common::Hex(validation.Root) +
                   " blocks_address=" + common::Hex(validation.BlocksAddress) +
                   " first_block=" + common::Hex(validation.Block0) +
                   " blocks_snapshot=" + std::to_string(observation.Blocks.size()) +
                   " boundary_readable=" + std::to_string(observation.BoundaryReadable) +
                   " current_block=" + std::to_string(observation.CurrentBlock) +
                   " byte_cursor=" + std::to_string(observation.ByteCursor) +
                   " current_block_offset=" + std::to_string(observation.CurrentBlockOffset) +
                   " byte_cursor_offset=" + std::to_string(observation.ByteCursorOffset) +
                   " entry_stride=" + std::to_string(observation.Fields.EntryStride) +
                   " header_offset=" + std::to_string(observation.Fields.HeaderOffset) +
                   " string_offset=" + std::to_string(observation.Fields.StringOffset) +
                   " length_shift=" + std::to_string(observation.Fields.LengthShift) +
                   " blocks_bit=" + std::to_string(observation.Fields.BlocksBit) +
                   " wide_mask=" + std::to_string(observation.Fields.WideMask) +
                   " candidate_strides=" +
                   (entryStrides.empty() ? std::string("none") : entryStrides) +
                   " known_narrow_prefix_count=" + std::to_string(observation.KnownNarrowPrefix.size()) +
                   " known_narrow_prefix=" +
                   (knownNarrowPrefix.empty() ? std::string("none") : knownNarrowPrefix);
        }

        std::string DiagnosticCounterList(const std::map<std::string, uint64_t> &counters)
        {
            std::string value;
            for (const auto &[name, count] : counters)
            {
                if (count == 0)
                    continue;
                if (!value.empty())
                    value += ",";
                value += name + ":" + std::to_string(count);
            }
            return value.empty() ? "none" : value;
        }

        std::string DiagnosticCounterListLimited(const std::map<std::string, uint64_t> &counters, size_t limit)
        {
            std::vector<std::pair<std::string, uint64_t>> ordered(counters.begin(), counters.end());
            std::sort(ordered.begin(), ordered.end(), [](const auto &left, const auto &right)
                      { return left.second != right.second ? left.second > right.second : left.first < right.first; });
            std::string value;
            const size_t count = std::min(limit, ordered.size());
            for (size_t index = 0; index < count; ++index)
            {
                if (!value.empty())
                    value += ",";
                value += ordered[index].first + ":" + std::to_string(ordered[index].second);
            }
            if (ordered.size() > count)
                value += (value.empty() ? "" : ",") + std::string("omitted:") + std::to_string(ordered.size() - count);
            return value.empty() ? "none" : value;
        }

        std::string DiagnosticToken(std::string value)
        {
            if (value.size() > 160)
                value.resize(160);
            for (char &character : value)
            {
                if (character == ' ' || character == '\t' || character == '\r' || character == '\n' ||
                    character == '=' || character == ',')
                    character = '_';
            }
            return value.empty() ? "unspecified" : value;
        }

        bool SameDomainContract(const NameStoreContract &left, const NameStoreContract &right)
        {
            return left.Root == right.Root && left.SameShape(right);
        }

        bool SameDomainContract(const ObjectArrayContract &left, const ObjectArrayContract &right)
        {
            return left.Root == right.Root && left.ObjectArray == right.ObjectArray;
        }

        bool SameDomainContract(const UObjectLayoutContract &left, const UObjectLayoutContract &right)
        {
            return left.ObjectRoot == right.ObjectRoot && left.UObject == right.UObject &&
                   left.FName.FName == right.FName.FName;
        }

        template <typename T>
        AnalysisStatus DomainStatus(const std::vector<T> &contracts)
        {
            const T *validated = nullptr;
            bool observed = false;
            bool ambiguous = false;
            for (const T &contract : contracts)
            {
                if (contract.State == ContractState::Validated)
                {
                    if (!validated)
                        validated = &contract;
                    else if (!SameDomainContract(*validated, contract))
                        ambiguous = true;
                }
                observed = observed || contract.State == ContractState::Observed;
                ambiguous = ambiguous || contract.State == ContractState::Ambiguous;
            }
            if (validated && !ambiguous)
                return AnalysisStatus::Validated;
            if (ambiguous)
                return AnalysisStatus::Ambiguous;
            if (observed)
                return AnalysisStatus::Observed;
            return AnalysisStatus::Unsupported;
        }

        template <typename T>
        AnalysisStatus DataDomainStatus(const std::vector<T> &contracts, bool scanComplete, bool ambiguous)
        {
            if (ambiguous)
                return AnalysisStatus::Ambiguous;
            const AnalysisStatus state = DomainStatus(contracts);
            if (!scanComplete)
            {
                if (state == AnalysisStatus::Unsupported)
                    return AnalysisStatus::Partial;
                if (state == AnalysisStatus::Validated)
                    return AnalysisStatus::Observed;
            }
            return state;
        }
    } // namespace

    const char *NameStoreFamilyName(NameStoreFamily family)
    {
        switch (family)
        {
        case NameStoreFamily::Pool:
            return "pool";
        case NameStoreFamily::Array:
            return "array";
        }
        return "unknown";
    }

    const char *AnalysisStatusName(AnalysisStatus status)
    {
        switch (status)
        {
        case AnalysisStatus::Failed:
            return "failed";
        case AnalysisStatus::Unsupported:
            return "unsupported";
        case AnalysisStatus::Partial:
            return "partial";
        case AnalysisStatus::Observed:
            return "observed";
        case AnalysisStatus::Validated:
            return "validated";
        case AnalysisStatus::Complete:
            return "complete";
        case AnalysisStatus::Ambiguous:
            return "ambiguous";
        }
        return "failed";
    }

    const char *DiagnosticSeverityName(DiagnosticSeverity severity)
    {
        switch (severity)
        {
        case DiagnosticSeverity::Debug:
            return "debug";
        case DiagnosticSeverity::Info:
            return "info";
        case DiagnosticSeverity::Warning:
            return "warning";
        case DiagnosticSeverity::Error:
            return "error";
        }
        return "info";
    }

    AnalysisSession::AnalysisSession(const MemoryView &memory, const module::ModuleImage &module,
                                     AnalysisSessionOptions options) noexcept
        : memory_(memory), module_(module), options_(std::move(options))
    {
    }

    AnalysisResult AnalysisSession::Run() const
    {
        AnalysisResult result;
        const uint64_t addressSpaceGeneration = memory_.AddressSpaceGeneration();

        if (!memory_.IsInitialized())
        {
            result.Status = AnalysisStatus::Failed;
            result.Reason = "memory-not-initialized";
            result.Diagnostics.push_back({DiagnosticSeverity::Error, "ANALYSIS_MEMORY_UNAVAILABLE",
                                          "The analysis session requires an initialized memory view."});
            return result;
        }

        if (!module_.IsValid())
        {
            result.Status = AnalysisStatus::Failed;
            result.Reason = "module-invalid";
            result.Diagnostics.push_back({DiagnosticSeverity::Error, "ANALYSIS_MODULE_INVALID",
                                          "The module base or range is invalid."});
            return result;
        }

        const ImageModel image(memory_, module_);
        result.Coverage.ModuleSegments = image.ModuleSegmentCount();
        result.Coverage.ExecutableSegments = image.ExecutableSegmentCount();
        result.Coverage.ExecutableBytes = image.ExecutableBytes();

        bool imageHeaderReadable = false;
        std::array<uint8_t, 16> header{};
        if (!memory_.IsReadable(module_.base, header.size()))
        {
            result.Status = AnalysisStatus::Partial;
            result.Reason = "image-header-unreadable";
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_IMAGE_HEADER_UNREADABLE",
                                          "The module header at the image base is not readable."});
        }
        else
        {
            const auto read = memory_.ReadBytes(module_.base, header.data(), header.size());
            if (!read.Ok())
            {
                result.Status = AnalysisStatus::Partial;
                result.Reason = "image-header-short-read";
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_IMAGE_HEADER_SHORT_READ",
                                              "The module header read was incomplete; bytes=" + std::to_string(read.transferred)});
            }
            else if (header[0] != 0x7F || header[1] != 'E' || header[2] != 'L' || header[3] != 'F')
            {
                result.Status = AnalysisStatus::Partial;
                result.Reason = "image-header-not-elf";
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_IMAGE_HEADER_NOT_ELF",
                                              "The module header is readable but does not carry an ELF magic."});
            }
            else
            {
                imageHeaderReadable = true;
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_IMAGE_HEADER_READ",
                                              "ELF header readable; executable_bytes=" + std::to_string(result.Coverage.ExecutableBytes) +
                                                  " executable_segments=" + std::to_string(result.Coverage.ExecutableSegments)});
            }
        }

        std::string rangeError;
        const CodeRangeSet codeRanges = RecoverCodeRanges(memory_, module_, rangeError);
        std::string functionError;
        const FunctionIndex functions = FunctionIndex::Build(image, codeRanges, functionError);
        result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_EVIDENCE",
                                      functions.DescribeStats()});
        if (functions.IsValid())
        {
            result.Coverage.FunctionCount = functions.Count();
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_INDEX_READY",
                                          "functions=" + std::to_string(functions.Count()) +
                                              " first=" + common::Hex(functions.FirstStart()) +
                                              " last=" + common::Hex(functions.LastStart())});

            FunctionRange firstRange;
            if (functions.Find(functions.FirstStart(), firstRange))
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_RANGE",
                                              "first=[" + common::Hex(firstRange.Start) + "," +
                                                  common::Hex(firstRange.End) + ") mode=" +
                                                  CodeModeName(firstRange.Mode) + " source=" + firstRange.Source +
                                                  " confidence=" + CodeEvidenceConfidenceName(firstRange.Confidence) +
                                                  " extent_precise=" + std::to_string(firstRange.ExtentPrecise) +
                                                  " conflicted=" + std::to_string(firstRange.Conflicted)});
            }
            else
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_FUNCTION_RANGE_UNAVAILABLE",
                                              "first=" + common::Hex(functions.FirstStart())});
            }

            FunctionRange lastRange;
            if (functions.Find(functions.LastStart(), lastRange))
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_RANGE",
                                              "last=[" + common::Hex(lastRange.Start) + "," +
                                                  common::Hex(lastRange.End) + ") mode=" +
                                                  CodeModeName(lastRange.Mode) + " source=" + lastRange.Source +
                                                  " confidence=" + CodeEvidenceConfidenceName(lastRange.Confidence) +
                                                  " extent_precise=" + std::to_string(lastRange.ExtentPrecise) +
                                                  " conflicted=" + std::to_string(lastRange.Conflicted)});
            }
            else
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_FUNCTION_RANGE_UNAVAILABLE",
                                              "last=" + common::Hex(functions.LastStart())});
            }
        }
        else
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_FUNCTION_INDEX_UNAVAILABLE",
                                          "reason=" + functionError});
        }

        if (codeRanges.Ranges.empty())
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_CODE_RANGE_UNAVAILABLE",
                                          "reason=" + rangeError});
        }
        else
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_RANGE_READY",
                                          "ranges=" + std::to_string(codeRanges.Ranges.size()) +
                                              " source=" + codeRanges.Source +
                                              " unknown_mode=" + std::to_string(codeRanges.UnknownModeRanges) +
                                              " ranges_precise=" + std::to_string(codeRanges.Precise) +
                                              " metadata_complete=" + std::to_string(codeRanges.Complete)});
        }
        const auto &codeStats = codeRanges.Stats;
        result.Diagnostics.push_back(
            {DiagnosticSeverity::Info, "ANALYSIS_CODE_EVIDENCE",
             "section_symbol_tables=" + std::to_string(codeStats.SectionSymbolTables) +
                 " dynamic_symbol_tables=" + std::to_string(codeStats.DynamicSymbolTables) +
                 " symbols_visited=" + std::to_string(codeStats.SymbolsVisited) +
                 " function_symbols=" + std::to_string(codeStats.FunctionSymbols) +
                 " mapping_symbols=" + std::to_string(codeStats.MappingSymbols) +
                 " exidx_entries=" + std::to_string(codeStats.ExidxEntries) +
                 " exidx_candidates=" + std::to_string(codeStats.ExidxCandidates) +
                 " trusted_symbol_entries=" + std::to_string(codeStats.TrustedFunctionEntries) +
                 " trusted_exidx_entries=" + std::to_string(codeStats.TrustedExidxEntries) +
                 " uncorroborated_exidx=" + std::to_string(codeStats.UncorroboratedExidx) +
                 " prologue_candidates=" + std::to_string(codeStats.PrologueCandidates) +
                 " mode_probe_ambiguities=" + std::to_string(codeStats.ModeProbeAmbiguities) +
                 " executable_bytes=" + std::to_string(codeStats.ExecutableBytes) +
                 " known_mode_bytes=" + std::to_string(codeStats.KnownModeBytes) +
                 " unknown_mode_bytes=" + std::to_string(codeStats.UnknownModeBytes) +
                 " data_bytes=" + std::to_string(codeStats.DataBytes) +
                 " conflict_bytes=" + std::to_string(codeStats.ConflictBytes) +
                 " data_ranges=" + std::to_string(codeStats.DataRanges) +
                 " conflict_ranges=" + std::to_string(codeStats.ConflictRanges) +
                 " read_failures=" + std::to_string(codeStats.ReadFailures) +
                 " budget_exhaustions=" + std::to_string(codeStats.BudgetExhaustions) +
                 " metadata_bytes=" + std::to_string(codeStats.MetadataBytesRead) +
                 " metadata_byte_budget=" + std::to_string(codeStats.MetadataByteBudget) +
                 " symbol_budget=" + std::to_string(codeStats.SymbolBudget) +
                 " exidx_entry_budget=" + std::to_string(codeStats.ExidxEntryBudget) +
                 " hash_words=" + std::to_string(codeStats.HashWordsVisited) +
                 " hash_word_budget=" + std::to_string(codeStats.HashWordBudget) +
                 " prologue_bytes=" + std::to_string(codeStats.PrologueBytesRead) +
                 " prologue_byte_budget=" + std::to_string(codeStats.PrologueByteBudget) +
                 " metadata_complete=" + std::to_string(codeRanges.Complete)});
        for (const std::string &diagnostic : codeRanges.Diagnostics)
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_EVIDENCE_DETAIL", diagnostic});
        const auto confirmedRange = std::find_if(codeRanges.Ranges.begin(), codeRanges.Ranges.end(),
                                                 [](const CodeRange &range)
                                                 { return range.HasConfirmedMode(); });
        FunctionRange firstEntry;
        const bool haveEntry = functions.EntryAt(0, firstEntry);
        const CodeMode primaryMode = haveEntry ? firstEntry.Mode : confirmedRange != codeRanges.Ranges.end() ? confirmedRange->Mode
                                                                                                             : CodeMode::Unknown;
        const auto decoder = CreateInstructionDecoder(module_.architecture, primaryMode);
        if (!decoder)
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_DECODER_UNSUPPORTED",
                                          "architecture=" + std::string(module::ModuleArchitectureName(module_.architecture)) +
                                              " mode=" + CodeModeName(primaryMode)});
        }
        else
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_DECODER_READY",
                                          "architecture=" + std::string(module::ModuleArchitectureName(module_.architecture)) +
                                              " mode=" + CodeModeName(primaryMode)});
            if (functions.IsValid())
            {
                FunctionRange firstRange;
                if (functions.Find(functions.FirstStart(), firstRange) &&
                    firstRange.Start <= UINTPTR_MAX && firstRange.End > firstRange.Start)
                {
                    const auto sampleDecoder = CreateInstructionDecoder(module_.architecture, firstRange.Mode);
                    if (!sampleDecoder || !firstRange.CanUseForContract())
                        firstRange.End = firstRange.Start;
                    CodeWindow window(image.Memory(), 256);
                    Instruction instruction;
                    uintptr_t at = static_cast<uintptr_t>(firstRange.Start);
                    size_t decoded = 0;
                    size_t other = 0;
                    size_t clobbered = 0;
                    constexpr size_t kSampleLimit = 16;
                    const uint32_t stride = sampleDecoder ? sampleDecoder->Stride() : 1;
                    while (decoded < kSampleLimit && at < firstRange.End)
                    {
                        const size_t available = static_cast<size_t>(std::min<uint64_t>(sampleDecoder->MaxInstructionBytes(),
                                                                                        firstRange.End - at));
                        if (available < stride)
                            break;
                        const uint8_t *bytes = window.At(at, available);
                        if (!bytes || !sampleDecoder->Decode(bytes, available, at, instruction))
                            break;
                        const uint32_t length = instruction.Length;
                        if (length < stride || length > available || length % stride != 0)
                            break;
                        ++decoded;
                        if (instruction.Kind == InstructionKind::Other)
                            ++other;
                        if (instruction.bClobbersAll)
                            ++clobbered;
                        at += length;
                    }
                    result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_DECODER_SAMPLE",
                                                  "decoded=" + std::to_string(decoded) +
                                                      " other=" + std::to_string(other) +
                                                      " clobbered=" + std::to_string(clobbered) +
                                                      " bytes=" + std::to_string(window.BytesFetched())});
                }
            }
        }

        bool objectContractsAmbiguous = false;
        bool uobjectLayoutsAmbiguous = false;
        bool nameContractsAmbiguous = false;
        bool nameScanCompleteWithoutPoolWitnesses = false;
        bool provisionalPoolWitnessRequired = false;
        std::vector<uintptr_t> nameRootHints = options_.NameRootHints;
        if (!codeRanges.Ranges.empty())
        {
            NameContractScanOptions options;
            const NameContractScanResult scan = ScanNameContracts(image, functions, codeRanges, options);
            result.Coverage.ScannedInstructions = scan.Instructions;
            result.Coverage.CodeScanFetchedBytes = scan.FetchedBytes;
            result.Coverage.CodeScanDecodedBytes = scan.DecodedBytes;
            result.Coverage.CodeScanComplete = scan.IsComplete();
            result.Coverage.DecodedRanges = scan.DecodedRanges;
            result.Coverage.UnknownModeRanges = scan.UnknownModeRanges;
            const auto &recognition = scan.Recognition;
            result.Diagnostics.push_back(
                {DiagnosticSeverity::Info, "ANALYSIS_CONTRACT_RECOGNITION",
                 "decoded_ranges=" + std::to_string(scan.DecodedRanges) +
                     " unknown_mode_ranges=" + std::to_string(scan.UnknownModeRanges) +
                     " unknown_mode_bytes=" + std::to_string(scan.UnknownModeBytes) +
                     " data_ranges=" + std::to_string(scan.DataRanges) +
                     " data_bytes=" + std::to_string(scan.DataBytes) +
                     " conflicting_mode_ranges=" + std::to_string(scan.ConflictingModeRanges) +
                     " untrusted_entries=" + std::to_string(scan.UntrustedEntries) +
                     " function_index_missing=" + std::to_string(scan.FunctionIndexMissing) +
                     " base_instructions=" + std::to_string(recognition.BaseInstructions) +
                     " literal_slots=" + std::to_string(recognition.LiteralSlots) +
                     " block_slots=" + std::to_string(recognition.BlockSlots) +
                     " entry_addresses=" + std::to_string(recognition.EntryAddresses) +
                     " entry_split_mismatches=" + std::to_string(recognition.EntrySplitMismatches) +
                     " header_loads=" + std::to_string(recognition.HeaderLoads) +
                     " record_attempts=" + std::to_string(recognition.RecordAttempts) +
                     " records_without_header=" + std::to_string(recognition.RecordsWithoutHeader) +
                     " rejected_blocks_offset=" + std::to_string(recognition.RejectedBlocksOffset) +
                     " rejected_blocks_bit=" + std::to_string(recognition.RejectedBlocksBit) +
                     " rejected_stride=" + std::to_string(recognition.RejectedStride) +
                     " rejected_header_offset=" + std::to_string(recognition.RejectedHeaderOffset) +
                     " rejected_string_offset=" + std::to_string(recognition.RejectedStringOffset) +
                     " rejected_length_shift=" + std::to_string(recognition.RejectedLengthShift) +
                     " rejected_id_mask=" + std::to_string(recognition.RejectedIdMask) +
                     " array_chunk_shifts=" + std::to_string(recognition.ArrayChunkShifts) +
                     " array_chunk_slots=" + std::to_string(recognition.ArrayChunkSlots) +
                     " array_entry_slots=" + std::to_string(recognition.ArrayEntrySlots) +
                     " array_entry_loads=" + std::to_string(recognition.ArrayEntryLoads) +
                     " array_index_loads=" + std::to_string(recognition.ArrayIndexLoads) +
                     " array_text_bases=" + std::to_string(recognition.ArrayTextBases) +
                     " array_record_attempts=" + std::to_string(recognition.ArrayRecordAttempts) +
                     " array_records_without_index=" + std::to_string(recognition.ArrayRecordsWithoutIndex) +
                     " array_records_without_text=" + std::to_string(recognition.ArrayRecordsWithoutText) +
                     " rejected_array_chunks_offset=" + std::to_string(recognition.RejectedArrayChunksOffset) +
                     " rejected_array_chunk_shift=" + std::to_string(recognition.RejectedArrayChunkShift) +
                     " rejected_array_entry_stride=" + std::to_string(recognition.RejectedArrayEntryStride) +
                     " rejected_array_index_offset=" + std::to_string(recognition.RejectedArrayIndexOffset) +
                     " rejected_array_string_offset=" + std::to_string(recognition.RejectedArrayStringOffset) +
                     " incomplete_records=" + std::to_string(recognition.IncompleteRecords) +
                     " contract_limit_hits=" + std::to_string(recognition.ContractLimitHits) +
                     " rejected_index_origins=" + std::to_string(recognition.RejectedIndexOrigins) +
                     " root_hint_attempts=" + std::to_string(recognition.RootHintAttempts) +
                     " root_hints=" + std::to_string(scan.RootHints.size()) +
                     " root_hint_limit_hits=" + std::to_string(recognition.RootHintLimitHits) +
                     " accessor_summaries=" + std::to_string(recognition.AccessorSummaries) +
                     " accessor_instructions=" + std::to_string(recognition.AccessorInstructions) +
                     " accessor_limit_hits=" + std::to_string(recognition.AccessorLimitHits) +
                     " untrusted_accessor_entries=" + std::to_string(recognition.UntrustedAccessorEntries) +
                     " untrusted_contract_entries=" + std::to_string(recognition.UntrustedContractEntries) +
                     " block_index_roles=" + std::to_string(recognition.BlockIndexRoles) +
                     " entry_index_roles=" + std::to_string(recognition.EntryIndexRoles) +
                     " block_slot_load_attempts=" + std::to_string(recognition.BlockSlotLoadAttempts) +
                     " global_base_load_attempts=" + std::to_string(recognition.GlobalBaseLoadAttempts) +
                     " global_base_pointer_loads=" + std::to_string(recognition.GlobalBasePointerLoads) +
                     " global_base_other_loads=" + std::to_string(recognition.GlobalBaseOtherLoads) +
                     " block_pointer_loads=" + std::to_string(recognition.BlockPointerLoads) +
                     " entry_combine_candidates=" + std::to_string(recognition.EntryCombineCandidates) +
                     " entry_load_attempts=" + std::to_string(recognition.EntryLoadAttempts) +
                     " entry_combine_shift_rejected=" + std::to_string(recognition.EntryCombineShiftRejected) +
                     " entry_combine_block_bits_rejected=" + std::to_string(recognition.EntryCombineBlockBitsRejected) +
                     " entry_combine_origin_mismatch=" + std::to_string(recognition.EntryCombineOriginMismatch) +
                     " entry_combine_mask_invalid=" + std::to_string(recognition.EntryCombineMaskInvalid) +
                     " unindexed_block_pointer_combinations=" +
                     std::to_string(recognition.UnindexedBlockPointerCombinations) +
                     " conditional_chain_writes_invalidated=" +
                     std::to_string(recognition.ConditionalChainWritesInvalidated) +
                     " tracked_role_overwrites=" + std::to_string(recognition.TrackedRoleOverwrites) +
                     " arm32_predicated_processed=" +
                     std::to_string(recognition.Arm32PredicatedInstructionsProcessed) +
                     " arm32_predicated_control_stops=" + std::to_string(recognition.Arm32PredicatedControlStops) +
                     " thumb32_push_decoded=" + std::to_string(recognition.Thumb32PushDecoded) +
                     " thumb32_push_not_decoded=" + std::to_string(recognition.Thumb32PushNotDecoded) +
                     " interprocedural_witness_attempts=" +
                     std::to_string(recognition.InterproceduralWitnessAttempts) +
                     " interprocedural_witness_scans=" + std::to_string(recognition.InterproceduralWitnessScans) +
                     " interprocedural_witness_limit_hits=" +
                     std::to_string(recognition.InterproceduralWitnessLimitHits) +
                     " interprocedural_witness_instructions=" +
                     std::to_string(recognition.InterproceduralWitnessInstructions) +
                     " interprocedural_witness_paths=" +
                     std::to_string(recognition.InterproceduralWitnessPaths) +
                     " interprocedural_witness_branch_edges=" +
                     std::to_string(recognition.InterproceduralWitnessBranchEdges) +
                     " interprocedural_witness_calls_seen=" +
                     std::to_string(recognition.InterproceduralWitnessCallsSeen) +
                     " interprocedural_witness_calls_unsummarized=" +
                     std::to_string(recognition.InterproceduralWitnessCallsUnSummarized) +
                     " interprocedural_witness_incomplete_scans=" +
                     std::to_string(recognition.InterproceduralWitnessIncompleteScans) +
                     " interprocedural_witness_complete_contracts=" +
                     std::to_string(recognition.InterproceduralWitnessCompleteContracts) +
                     " interprocedural_witness_diagnostics=" +
                     std::to_string(scan.InterproceduralWitnessDiagnostics.size()) +
                     " interprocedural_witness_diagnostics_omitted=" +
                     std::to_string(scan.InterproceduralWitnessDiagnosticsOmitted) +
                     " root_hints_complete=" + std::to_string(scan.RootHintsComplete())});
            for (const std::string &diagnostic : scan.InterproceduralWitnessDiagnostics)
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_INTERPROCEDURAL_WITNESS", diagnostic});
            result.Diagnostics.push_back(
                {DiagnosticSeverity::Info, "ANALYSIS_CONTRACT_FLOW",
                 "role_combinations=" + DiagnosticCounterListLimited(recognition.RoleCombinations, 24) +
                     " role_transitions=" + DiagnosticCounterListLimited(recognition.RoleTransitions, 24) +
                     " role_combine_rejections=" + DiagnosticCounterListLimited(recognition.RoleCombineRejections, 24) +
                     " load_base_roles=" + DiagnosticCounterListLimited(recognition.LoadBaseRoles, 24) +
                     " block_slot_load_results=" + DiagnosticCounterListLimited(recognition.BlockSlotLoadResults, 24) +
                     " entry_load_results=" + DiagnosticCounterListLimited(recognition.EntryLoadResults, 24) +
                     " accessor_results=" + DiagnosticCounterListLimited(recognition.AccessorResults, 24)});
            if (!scan.Error.empty())
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_CONTRACT_SCAN_FAILED",
                                              "reason=" + scan.Error});
            }
            result.Diagnostics.push_back(
                {scan.Contracts.empty() || !result.Coverage.CodeScanComplete ? DiagnosticSeverity::Warning
                                                                             : DiagnosticSeverity::Info,
                 scan.Contracts.empty() ? "ANALYSIS_CONTRACT_SCAN_EMPTY" : "ANALYSIS_CONTRACT_SCAN",
                 "instructions=" + std::to_string(scan.Instructions) +
                     " function_starts=" + std::to_string(scan.FunctionStarts) +
                     " contracts=" + std::to_string(scan.Contracts.size()) +
                     " skipped_prefix_bytes=" + std::to_string(scan.SkippedPrefixBytes) +
                     " unreadable_segments=" + std::to_string(scan.UnreadableSegments) +
                     " segments_without_function_start=" + std::to_string(scan.SegmentsWithoutFunctionStart) +
                     " read_truncated_segments=" + std::to_string(scan.ReadTruncatedSegments) +
                     " decode_truncated_segments=" + std::to_string(scan.DecodeTruncatedSegments) +
                     " extent_truncated_segments=" + std::to_string(scan.ExtentTruncatedSegments) +
                     " entry_boundary_resets=" + std::to_string(scan.EntryBoundaryResets) +
                     " control_flow_paths=" + std::to_string(scan.ControlFlowPaths) +
                     " control_flow_path_limit_hits=" + std::to_string(scan.ControlFlowPathLimitHits) +
                     " control_flow_incomplete=" + std::to_string(scan.ControlFlowIncomplete) +
                     " recovered_after_decode_failures=" + std::to_string(scan.RecoveredAfterDecodeFailures) +
                     " basic_block_stops=" + std::to_string(scan.BasicBlockStops) +
                     " unvisited_entry_bytes=" + std::to_string(scan.UnvisitedEntryBytes) +
                     " untrusted_entry_bytes=" + std::to_string(scan.UntrustedEntryBytes) +
                     " range_evidence_complete=" + std::to_string(scan.RangeEvidenceComplete) +
                     " function_evidence_complete=" + std::to_string(scan.FunctionEvidenceComplete) +
                     " budget_exhausted=" + std::to_string(scan.BudgetExhausted) +
                     " stop_reason_kinds=" + std::to_string(scan.BasicBlockStopReasons.size()) +
                     " stop_samples=" + std::to_string(scan.BasicBlockStopSamples.size()) +
                     " diagnostic_traces=" + std::to_string(scan.DiagnosticTraces.size()) +
                     " complete=" + std::to_string(result.Coverage.CodeScanComplete)});
            for (const auto &[reason, count] : scan.BasicBlockStopReasons)
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_SCAN_STOP_REASON",
                                              "reason=" + reason + " count=" + std::to_string(count)});
            }
            for (const std::string &sample : scan.BasicBlockStopSamples)
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_SCAN_STOP_SAMPLE", sample});
            for (size_t traceIndex = 0; traceIndex < scan.DiagnosticTraces.size(); ++traceIndex)
            {
                const NameContractDiagnosticTrace &trace = scan.DiagnosticTraces[traceIndex];
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_TRACE",
                                              "id=" + std::to_string(traceIndex) + " " + trace.Summary});
                for (size_t stepIndex = 0; stepIndex < trace.Steps.size(); ++stepIndex)
                    result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_TRACE_STEP",
                                                  "id=" + std::to_string(traceIndex) +
                                                      " step=" + std::to_string(stepIndex) + " " +
                                                      trace.Steps[stepIndex]});
            }
            result.NameStores = scan.Contracts;
            nameRootHints.insert(nameRootHints.end(), scan.RootHints.begin(), scan.RootHints.end());
        }

        {
            NameStoreScanResult names = ScanNameStores(image, result.NameStores, nameRootHints);
            nameContractsAmbiguous = names.ContractsAmbiguous;
            nameScanCompleteWithoutPoolWitnesses = names.IsCompleteWithoutProvisionalPoolWitnesses();
            provisionalPoolWitnessRequired = names.ProvisionalPoolWitnessRequired;
            result.AddressSpaceChanged = names.AddressSpaceChanged;
            result.Coverage.NameScanPlannedBytes = names.PlannedBytes;
            result.Coverage.NameScanReadBytes = names.ScannedBytes;
            result.Coverage.NameScanComplete = names.IsComplete();
            std::map<std::string, uint64_t> provisionalCaptureOutcomes;
            for (const NameValidation &validation : names.Validations)
            {
                if (validation.ProvisionalCaptureStatus != ProvisionalPoolCaptureStatus::NotAttempted)
                    ++provisionalCaptureOutcomes[ProvisionalPoolCaptureStatusName(validation.ProvisionalCaptureStatus)];
            }
            result.NameStores = std::move(names.Contracts);
            result.NameValidations = std::move(names.Validations);
            result.Diagnostics.push_back(
                {result.Coverage.NameScanComplete ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                 "ANALYSIS_NAME_DATA_SCAN",
                 "planned_bytes=" + std::to_string(names.PlannedBytes) +
                     " scanned_bytes=" + std::to_string(names.ScannedBytes) +
                     " scan_read_failures=" + std::to_string(names.ScanReadFailures) +
                     " candidate_read_failures=" + std::to_string(names.CandidateReadFailures) +
                     " probe_read_failures=" + std::to_string(names.ProbeReadFailures) +
                     " root_window_read_failures=" + std::to_string(names.RootWindowReadFailures) +
                     " reference_read_failures=" + std::to_string(names.ReferenceReadFailures) +
                     " reference_paths=" + std::to_string(names.ReferencePaths) +
                     " discarded_references=" + std::to_string(names.DiscardedReferences) +
                     " rejected_candidates=" + std::to_string(names.RejectedCandidates) +
                     " rejected_pool_aliases=" + std::to_string(names.RejectedPoolAliases) +
                     " strong_pool_prefixes=" + std::to_string(names.StrongPoolPrefixes) +
                     " strong_array_prefixes=" + std::to_string(names.StrongArrayPrefixes) +
                     " code_pool_shapes=" + std::to_string(names.CodePoolShapes) +
                     " code_pool_shapes_root_unresolved=" + std::to_string(names.CodePoolShapesRootUnresolved) +
                     " code_pool_table_join_matches=" + std::to_string(names.CodePoolTableJoinMatches) +
                     " code_pool_table_join_mismatches=" + std::to_string(names.CodePoolTableJoinMismatches) +
                     " code_pool_table_shape_join_matches=" +
                     std::to_string(names.CodePoolTableShapeJoinMatches) +
                     " code_pool_shape_shadowed_generic_candidates=" +
                     std::to_string(names.CodePoolShapeShadowedGenericCandidates) +
                     " code_pool_shape_duplicate_candidates=" +
                     std::to_string(names.CodePoolShapeDuplicateCandidates) +
                     " pointer_roots=" + std::to_string(names.PointerRoots) +
                     " tables=" + std::to_string(names.Tables) +
                     " candidates=" + std::to_string(names.Candidates) +
                     " validated_candidates=" + std::to_string(names.ValidatedCandidates) +
                     " unresolved_arrays=" + std::to_string(names.UnresolvedArrays) +
                     " unresolved_pools=" + std::to_string(names.UnresolvedPools) +
                     " read_operations=" + std::to_string(names.ReadOperations) +
                     " read_bytes=" + std::to_string(names.ReadBytes) +
                     " budget_exhausted=" + std::to_string(names.BudgetExhausted) +
                     " resource_limit_reached=" + std::to_string(names.ResourceLimitReached) +
                     " validation_incomplete=" + std::to_string(names.ValidationIncomplete) +
                     " provisional_pool_witness_required=" +
                     std::to_string(names.ProvisionalPoolWitnessRequired) +
                     " provisional_capture_outcomes=" + DiagnosticCounterList(provisionalCaptureOutcomes) +
                     " contracts_ambiguous=" + std::to_string(names.ContractsAmbiguous) +
                     " address_space_changed=" + std::to_string(names.AddressSpaceChanged) +
                     " complete=" + std::to_string(result.Coverage.NameScanComplete) +
                     (names.Error.empty() ? "" : " error=" + names.Error)});
            for (const auto &root : names.Roots)
            {
                result.Diagnostics.push_back(
                    {root.Outcome == "validated" ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                     "ANALYSIS_NAME_ROOT",
                     "family=" + std::string(NameStoreFamilyName(root.Family)) +
                         " reference=" + common::Hex(root.Reference) + " table=" + common::Hex(root.Table) +
                         " first_block=" + common::Hex(root.FirstBlock) + " outcome=" + root.Outcome});
            }
            for (size_t index = 0; index < result.NameStores.size(); ++index)
            {
                const NameStoreContract &contract = result.NameStores[index];
                const NameValidation &validation = result.NameValidations[index];
                const bool validated = validation.IsValidated();
                const bool isPool = contract.Family == NameStoreFamily::Pool;

                const std::string root = validation.Root != 0 ? common::Hex(validation.Root)
                                         : contract.Root == 0 ? "unresolved"
                                                              : common::Hex(contract.Root);
                const std::string target = "target=NameStore family=" + std::string(NameStoreFamilyName(contract.Family)) +
                                           " root=" + root;
                std::string contractMessage = target;
                if (isPool)
                {
                    const NamePoolFields &fields = contract.NamePool;
                    contractMessage += " blocks_offset=" + std::to_string(fields.BlocksOffset) +
                                       " blocks_bit=" + std::to_string(fields.BlocksBit) +
                                       " entry_stride=" + std::to_string(fields.EntryStride) +
                                       " header_offset=" + std::to_string(fields.HeaderOffset) +
                                       " string_offset=" + std::to_string(fields.StringOffset) +
                                       " length_shift=" + std::to_string(fields.LengthShift) +
                                       " wide_mask=" + std::to_string(fields.WideMask);
                }
                else
                {
                    const NameArrayFields &fields = contract.NameArray;
                    contractMessage += " chunks_offset=" + std::to_string(fields.ChunksOffset) +
                                       " chunk_shift=" + std::to_string(fields.ChunkShift) +
                                       " slot_stride=" + std::to_string(fields.SlotStride) +
                                       " entry_index_offset=" + std::to_string(fields.EntryIndexOffset) +
                                       " string_offset=" + std::to_string(fields.StringOffset);
                }
                contractMessage += " complete=" + std::to_string(contract.Complete()) +
                                   " state=" + ContractStateName(contract.State) +
                                   " evidence_sites=" + std::to_string(contract.Evidence.size());
                for (const EvidenceStep &step : contract.Evidence)
                {
                    if (step.Kind == EvidenceKind::GlobalBase)
                        contractMessage += " global_site=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::UnresolvedRoot)
                        contractMessage += " unresolved_at=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::DataTable)
                        contractMessage += " data_table=" + common::Hex(step.Site) + ":block0=" +
                                           common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::TableLoad)
                        contractMessage += " table_load=" + common::Hex(step.Site) + ":blocks_offset=" +
                                           std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::EntryLoad)
                        contractMessage += " entry_load=" + common::Hex(step.Site) + ":stride_or_site=" +
                                           std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::HeaderLoad)
                        contractMessage += " header_load=" + common::Hex(step.Site) + ":offset=" +
                                           std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::HeaderLengthShiftWitness)
                        contractMessage += " header_length_shift=" + common::Hex(step.Site) + ":header_site=" +
                                           common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::WidthTest)
                        contractMessage += " width_test=" + common::Hex(step.Site) + ":mask=" +
                                           common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::Mask)
                        contractMessage += " id_mask=" + common::Hex(step.Site) + ":mask=" +
                                           common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::Shift)
                        contractMessage += " shift=" + common::Hex(step.Site) + ":value=" +
                                           std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::TextOffset)
                        contractMessage += " text_offset=" + common::Hex(step.Site) + ":offset=" +
                                           std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::DataReference)
                        contractMessage += " data_reference=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::ObjectNameIndexWitness)
                        contractMessage += " object_name_index_witness=" + common::Hex(step.Site) +
                                           ":" + std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::NameWidthDataWitness)
                        contractMessage += " name_width_data_witness=" + common::Hex(step.Site) +
                                           ":" + std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::FunctionEntryWitness)
                        contractMessage += " function_entry_witness=" + common::Hex(step.Site) +
                                           ":confidence=" + std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::CodeModeWitness)
                        contractMessage += " code_mode_witness=" + common::Hex(step.Site) +
                                           ":mode=" + std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::CodeScanBoundWitness)
                        contractMessage += " code_scan_bound_witness=" + common::Hex(step.Site) +
                                           ":end=" + common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::CallArgument)
                        contractMessage += " call_argument=" + common::Hex(step.Site) +
                                           ":entry_site=" + common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::DirectCallWitness)
                        contractMessage += " direct_call=" + common::Hex(step.Site) +
                                           ":target=" + common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::CodeDataTableWitness)
                        contractMessage += " code_data_table=" + common::Hex(step.Site) +
                                           ":block0=" + common::Hex(step.Value);
                    else if (step.Kind == EvidenceKind::CodeDataTableShapeWitness)
                        contractMessage += " code_data_table_shape=" + common::Hex(step.Site) +
                                           ":block0=" + common::Hex(step.Value);
                }
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CONTRACT", std::move(contractMessage)});
                if (validation.ProvisionalCaptureStatus != ProvisionalPoolCaptureStatus::NotAttempted)
                {
                    const bool captureUsable = validation.ProvisionalPool.has_value() &&
                                               validation.ProvisionalPool->BoundaryReadable;
                    result.Diagnostics.push_back(
                        {captureUsable ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                         "ANALYSIS_NAME_POOL_PROVISIONAL_CAPTURE",
                         ProvisionalCaptureDetail(validation)});
                }

                if (validation.Decoder)
                {
                    const NameTextCodec &decoderValue = *validation.Decoder;
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_DECODER",
                         "family=" + std::string(NameTextFamilyName(decoderValue.Family)) +
                             " key=" + std::to_string(decoderValue.Key) +
                             " key_source=" + NameKeySourceName(decoderValue.Family) +
                             " known_pairs=" + std::to_string(validation.KnownMatched) +
                             " plausible=" + std::to_string(validation.KnownPlausible) + "/" +
                             std::to_string(validation.KnownWalked) +
                             " consistency=" + std::to_string(validation.KnownMatched) + "/" +
                             std::to_string(validation.KnownMatched) +
                             " samples=" + std::to_string(validation.Block0Valid + validation.HighBlockValid) + "/" +
                             std::to_string(validation.Block0Samples + validation.HighBlockSamples) +
                             " narrow_samples=" + std::to_string(validation.NarrowSamples) +
                             " wide_samples=" + std::to_string(validation.WideSamples) +
                             " walked=" + std::to_string(validation.KnownWalked) +
                             " status=" + (validation.DecoderValidated ? "validated" : "observed")});
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_KNOWN_NAMES",
                         "target=" + std::string(isPool ? "NamePool" : "NameArray") +
                             " family=" + NameTextFamilyName(decoderValue.Family) +
                             " matched=" + std::to_string(validation.KnownMatched) +
                             " plausible=" + std::to_string(validation.KnownPlausible) + "/" +
                             std::to_string(validation.KnownWalked) +
                             " names=" + validation.KnownNamesPreview});
                }

                std::string validationMessage = target;
                if (!validated)
                    validationMessage += " reason=" + validation.Failure;

                if (!isPool)
                {
                    validationMessage += " chunks=" + common::Hex(validation.BlocksAddress) +
                                         " chunk0=" + common::Hex(validation.Block0) +
                                         " block_size=" + std::to_string(validation.BlockSize);
                }
                else if (validated)
                {
                    if (!validation.BoundaryReadable)
                    {
                        result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_BOUNDARY_UNAVAILABLE",
                                                      target + " " + validation.BoundaryDetail});
                    }
                    validationMessage += " blocks=" + common::Hex(validation.BlocksAddress) +
                                         " block0=" + common::Hex(validation.Block0) +
                                         " current_block=" + std::to_string(validation.CurrentBlock) +
                                         " byte_cursor=" + std::to_string(validation.ByteCursor) +
                                         " block_size=" + std::to_string(validation.BlockSize) +
                                         " published_blocks=" + std::to_string(validation.AllocatedBlocks) +
                                         " boundary=" + (validation.BoundaryReadable ? validation.BoundaryDetail : "unavailable") +
                                         " current_offset=" + std::to_string(validation.CurrentBlockOffset) +
                                         " cursor_offset=" + std::to_string(validation.ByteCursorOffset);
                }
                if (validated || !isPool)
                {
                    validationMessage += " known_names=" + std::to_string(validation.KnownMatched) +
                                         " known_plausible=" + std::to_string(validation.KnownPlausible) + "/" +
                                         std::to_string(validation.KnownWalked);
                    if (!isPool)
                        validationMessage += " element_index=" + std::to_string(validation.ElementIndexMatched) + "/" +
                                             std::to_string(validation.ElementIndexTested);
                    validationMessage += " block0_samples=" + std::to_string(validation.Block0Valid) + "/" +
                                         std::to_string(validation.Block0Samples) +
                                         " high_block_samples=" + std::to_string(validation.HighBlockValid) + "/" +
                                         std::to_string(validation.HighBlockSamples);
                }
                validationMessage += " attempts=" + std::to_string(validation.AttemptedRoots) +
                                     " root_ambiguous=" + std::to_string(validation.RootAmbiguous) +
                                     " evidence_complete=" + std::to_string(validation.EvidenceComplete) +
                                     " snapshot_changed=" + std::to_string(validation.SnapshotChanged) +
                                     " read_budget_exhausted=" + std::to_string(validation.ReadBudgetExhausted) +
                                     " resource_limit_reached=" + std::to_string(validation.ResourceLimitReached) +
                                     " required_read_failed=" + std::to_string(validation.RequiredReadFailed) +
                                     " read_operations=" + std::to_string(validation.ReadOperations) +
                                     " read_bytes=" + std::to_string(validation.ReadBytes) +
                                     " read_failures=" + std::to_string(validation.ReadFailures);
                if (isPool)
                {
                    validationMessage += " provisional_capture_status=";
                    validationMessage += ProvisionalPoolCaptureStatusName(validation.ProvisionalCaptureStatus);
                }
                if (validated)
                {
                    validationMessage += " state=validated";
                    result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_VALIDATION",
                                                  std::move(validationMessage)});
                }
                else
                {
                    if (!validation.FailureDetail.empty())
                        validationMessage += " detail=" + validation.FailureDetail;
                    if (!validation.LayoutDetail.empty())
                        validationMessage += " layout_detail=" + validation.LayoutDetail;
                    if (isPool)
                    {
                        if (validation.AllocatedBlocks != 0)
                            validationMessage += " published_blocks=" + std::to_string(validation.AllocatedBlocks);
                        if (!validation.BoundaryDetail.empty())
                            validationMessage += " boundary=" + validation.BoundaryDetail;
                        if (validation.CurrentBlockOffset >= 0)
                            validationMessage += " current_offset=" + std::to_string(validation.CurrentBlockOffset) +
                                                 " cursor_offset=" + std::to_string(validation.ByteCursorOffset);
                    }
                    if (!validation.FirstEntryHex.empty())
                        validationMessage += " raw_entry0=" + validation.FirstEntryHex;
                    result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_VALIDATION_FAILED",
                                                  std::move(validationMessage)});
                }
            }
        }

        // 数据阶段独立于代码分析
        // 即使解码器或函数索引不可用，内存中的结构证据仍应产生结论，而不是被整体跳过
        {
            NameStoreView dataNameView;
            NameTextCodec dataNameDecoder{};
            if (result.Coverage.NameScanComplete && !nameContractsAmbiguous && !result.AddressSpaceChanged &&
                DomainStatus(result.NameStores) == AnalysisStatus::Validated)
            {
                size_t selected = result.NameStores.size();
                for (size_t index = 0; index < result.NameStores.size(); ++index)
                {
                    if (result.NameStores[index].State == ContractState::Validated)
                    {
                        selected = index;
                        break;
                    }
                }
                if (selected < result.NameStores.size())
                {
                    const auto found = std::find_if(result.NameValidations.begin(), result.NameValidations.end(),
                                                    [&](const NameValidation &validation)
                                                    { return validation.ContractIndex == selected && validation.IsBindable() &&
                                                             validation.Decoder.has_value(); });
                    if (found != result.NameValidations.end())
                    {
                        dataNameView = NameStoreView::From(result.NameStores[selected]);
                        dataNameView.Root = found->Root;
                        if (dataNameView.Family == NameStoreFamily::Pool)
                        {
                            dataNameView.PublishedBlocks = found->CurrentBlock + 1;
                            dataNameView.PublishedByteCursor = found->ByteCursor;
                        }
                        dataNameDecoder = *found->Decoder;
                    }
                }
            }
            const ObjectContractScanResult objectScan =
                ScanObjectContracts(image, dataNameView, dataNameDecoder, ObjectContractScanOptions{},
                                    result.NameValidations);
            objectContractsAmbiguous = objectScan.ContractsAmbiguous;
            uobjectLayoutsAmbiguous = objectScan.UObjectLayoutsAmbiguous;
            result.AddressSpaceChanged = result.AddressSpaceChanged || objectScan.AddressSpaceChanged;
            result.Coverage.DataScanPlannedBytes = objectScan.PlannedBytes;
            result.Coverage.DataScanReadBytes = objectScan.ScannedBytes;
            result.Coverage.ObjectArrayScanComplete = objectScan.IsObjectArrayComplete();
            result.Coverage.ObjectScanComplete = objectScan.IsComplete();
            std::set<size_t> provisionalPoolContracts;
            size_t provisionalSnapshotCount = 0;
            std::vector<std::string> provisionalPoolDetails;
            for (const NameValidation &validation : result.NameValidations)
            {
                if (validation.Family == NameStoreFamily::Pool && validation.ProvisionalPool)
                {
                    provisionalPoolContracts.insert(validation.ContractIndex);
                    ++provisionalSnapshotCount;
                    if (provisionalPoolDetails.size() < 16)
                        provisionalPoolDetails.push_back(NamePoolProvisionalDetail(validation));
                }
            }
            std::set<size_t> pendingPoolContracts;
            std::map<size_t, std::pair<NameStoreContract, NameValidation>> pendingPoolPromotions;
            std::map<size_t, ::nextdumper::analysis::NamePoolWitness> pendingPoolWitnesses;
            std::set<size_t> confirmedPoolContracts;
            std::map<std::string, uint64_t> poolWitnessRejections;
            std::map<std::string, uint64_t> finalValidatorFailureDetails;
            uint64_t poolObjectWitnessRecheckAttempts = 0;
            uint64_t poolFinalValidationAttempts = 0;
            if (objectScan.NamePoolWitnessAmbiguous)
                nameContractsAmbiguous = true;
            const bool promotionGateOpen = objectScan.NamePoolWitnessSearchComplete &&
                                           !objectScan.NamePoolWitnessAmbiguous &&
                                           !objectScan.ContractsAmbiguous && !objectScan.AddressSpaceChanged;
            if (!objectScan.NamePoolWitnessSearchComplete)
                ++poolWitnessRejections["promotion_gate_search_incomplete"];
            if (objectScan.NamePoolWitnessAmbiguous)
                ++poolWitnessRejections["promotion_gate_witness_ambiguous"];
            if (objectScan.ContractsAmbiguous)
                ++poolWitnessRejections["promotion_gate_object_contracts_ambiguous"];
            if (objectScan.AddressSpaceChanged)
                ++poolWitnessRejections["promotion_gate_address_space_changed"];
            if (promotionGateOpen)
            {
                for (const ::nextdumper::analysis::NamePoolWitness &witness : objectScan.NamePoolWitnesses)
                {
                    if (!witness.FreshConfirmed)
                    {
                        ++poolWitnessRejections["witness_not_fresh_confirmed"];
                        continue;
                    }
                    if (witness.ContractIndex >= result.NameStores.size())
                    {
                        ++poolWitnessRejections["witness_store_index_out_of_range"];
                        continue;
                    }
                    if (witness.ContractIndex >= result.NameValidations.size())
                    {
                        ++poolWitnessRejections["witness_validation_index_out_of_range"];
                        continue;
                    }
                    const NameValidation &observed = result.NameValidations[witness.ContractIndex];
                    if (!observed.ProvisionalPool)
                    {
                        ++poolWitnessRejections["witness_provisional_snapshot_missing"];
                        continue;
                    }
                    if (observed.Root != witness.Root)
                    {
                        ++poolWitnessRejections["witness_name_root_mismatch"];
                        continue;
                    }
                    if (result.NameStores[witness.ContractIndex].Family != NameStoreFamily::Pool)
                    {
                        ++poolWitnessRejections["witness_store_family_mismatch"];
                        continue;
                    }
                    const auto hasRoot = [&](const ObjectArrayContract &contract)
                    { return contract.Root == witness.ObjectRoot; };
                    const auto rootSource = std::find_if(objectScan.Contracts.begin(), objectScan.Contracts.end(),
                                                         hasRoot);
                    if (rootSource == objectScan.Contracts.end())
                    {
                        ++poolWitnessRejections["object_source_root_missing"];
                        continue;
                    }
                    const auto publicationSafeSource = std::find_if(
                        objectScan.Contracts.begin(), objectScan.Contracts.end(),
                        [&](const ObjectArrayContract &contract)
                        { return hasRoot(contract) && contract.PublicationSafe; });
                    if (publicationSafeSource == objectScan.Contracts.end())
                    {
                        ++poolWitnessRejections["object_source_not_publication_safe"];
                        continue;
                    }
                    const auto completeObjectSource = std::find_if(
                        objectScan.Contracts.begin(), objectScan.Contracts.end(),
                        [&](const ObjectArrayContract &contract)
                        { return hasRoot(contract) && contract.PublicationSafe && contract.ObjectArray.Complete(); });
                    if (completeObjectSource == objectScan.Contracts.end())
                    {
                        ++poolWitnessRejections["object_source_layout_incomplete"];
                        continue;
                    }
                    const auto objectSource = std::find_if(
                        objectScan.Contracts.begin(), objectScan.Contracts.end(),
                        [&](const ObjectArrayContract &contract)
                        {
                            return hasRoot(contract) && contract.PublicationSafe && contract.ObjectArray.Complete() &&
                                   std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                               [&](const EvidenceStep &step)
                                               { return step.Kind == EvidenceKind::TableLoad &&
                                                        step.Value == witness.StorageRoot; });
                        });
                    if (objectSource == objectScan.Contracts.end())
                    {
                        ++poolWitnessRejections["object_source_storage_evidence_missing"];
                        continue;
                    }
                    const ObjectArrayFields &objectFields = objectSource->ObjectArray;
                    const auto validateObjectWitnesses = [&]()
                    {
                        if (witness.Objects.size() != witness.NamesResolved || witness.Objects.size() < 8 ||
                            objectFields.ItemStride <= 0 || objectFields.ItemIndexOffset < 0 ||
                            (!objectFields.Fixed && objectFields.ElementsPerChunk <= 0) ||
                            objectFields.ItemObjectOffset != 0 ||
                            objectFields.ItemIndexOffset != witness.InternalIndexOffset)
                            return ObjectWitnessRecheckFailure::ShapeMismatch;
                        const auto fieldAddress = [](uintptr_t base, int32_t offset) -> std::optional<uintptr_t>
                        {
                            if (offset < 0 || static_cast<uintptr_t>(offset) > UINTPTR_MAX - base)
                                return std::nullopt;
                            return base + static_cast<uintptr_t>(offset);
                        };
                        const auto storageAddress = fieldAddress(witness.ObjectRoot, objectFields.ObjectsOffset);
                        const auto countAddress = fieldAddress(witness.ObjectRoot, objectFields.NumElementsOffset);
                        uintptr_t storage = 0;
                        int32_t count = 0;
                        if (!storageAddress || !countAddress)
                            return ObjectWitnessRecheckFailure::RootAddressInvalid;
                        if (!memory_.ReadFreshBytes(*storageAddress, &storage, sizeof(storage)).Ok())
                            return ObjectWitnessRecheckFailure::RootStorageReadFailed;
                        if (storage != witness.StorageRoot)
                            return ObjectWitnessRecheckFailure::RootStorageMismatch;
                        if (!memory_.ReadFreshBytes(*countAddress, &count, sizeof(count)).Ok())
                            return ObjectWitnessRecheckFailure::RootCountReadFailed;
                        if (count != static_cast<int32_t>(objectSource->Observation.Count))
                            return ObjectWitnessRecheckFailure::RootCountMismatch;
                        for (const NamePoolObjectWitness &sample : witness.Objects)
                        {
                            if (sample.ObjectIndex < 0 || sample.ObjectIndex >= count)
                                return ObjectWitnessRecheckFailure::ObjectIndexOutOfRange;
                            const int32_t chunkIndex = objectFields.Fixed
                                                           ? 0
                                                           : sample.ObjectIndex / objectFields.ElementsPerChunk;
                            const int32_t within = objectFields.Fixed
                                                       ? sample.ObjectIndex
                                                       : sample.ObjectIndex % objectFields.ElementsPerChunk;
                            uintptr_t chunk = storage;
                            if (!objectFields.Fixed)
                            {
                                if (chunkIndex < 0 ||
                                    static_cast<uint32_t>(chunkIndex) >= objectSource->Observation.Chunks)
                                    return ObjectWitnessRecheckFailure::ChunkIndexInvalid;
                                const uint64_t chunkOffset = static_cast<uint64_t>(chunkIndex) * sizeof(uintptr_t);
                                if (chunkOffset > UINTPTR_MAX || chunkOffset > UINTPTR_MAX - storage)
                                    return ObjectWitnessRecheckFailure::ChunkSlotAddressInvalid;
                                const uintptr_t chunkSlot = storage + static_cast<uintptr_t>(chunkOffset);
                                if (!memory_.ReadFreshBytes(chunkSlot, &chunk, sizeof(chunk)).Ok())
                                    return ObjectWitnessRecheckFailure::ChunkPointerReadFailed;
                                if (chunk == 0)
                                    return ObjectWitnessRecheckFailure::ChunkPointerNull;
                            }
                            if (within < 0)
                                return ObjectWitnessRecheckFailure::ItemAddressInvalid;
                            const uint64_t itemOffset = static_cast<uint64_t>(within) *
                                                        static_cast<uint64_t>(objectFields.ItemStride);
                            if (itemOffset > UINTPTR_MAX || itemOffset > UINTPTR_MAX - chunk)
                                return ObjectWitnessRecheckFailure::ItemAddressInvalid;
                            const uintptr_t item = chunk + static_cast<uintptr_t>(itemOffset);
                            const auto indexAddress = fieldAddress(sample.Object, witness.InternalIndexOffset);
                            uintptr_t object = 0;
                            int32_t objectIndex = -1;
                            int32_t rawNameIndex = -1;
                            uintptr_t vtable = 0;
                            uintptr_t function = 0;
                            if (item != sample.Item)
                                return ObjectWitnessRecheckFailure::ItemMismatch;
                            if (!indexAddress)
                                return ObjectWitnessRecheckFailure::IndexAddressInvalid;
                            if (!memory_.ReadFreshBytes(item, &object, sizeof(object)).Ok())
                                return ObjectWitnessRecheckFailure::ObjectReadFailed;
                            if (object != sample.Object)
                                return ObjectWitnessRecheckFailure::ObjectMismatch;
                            if (!memory_.ReadFreshBytes(*indexAddress, &objectIndex, sizeof(objectIndex)).Ok())
                                return ObjectWitnessRecheckFailure::InternalIndexReadFailed;
                            if (objectIndex != sample.ObjectIndex)
                                return ObjectWitnessRecheckFailure::InternalIndexMismatch;
                            if (!memory_.ReadFreshBytes(sample.NameAddress, &rawNameIndex, sizeof(rawNameIndex)).Ok())
                                return ObjectWitnessRecheckFailure::NameIdReadFailed;
                            if (rawNameIndex != sample.RawNameIndex)
                                return ObjectWitnessRecheckFailure::NameIdMismatch;
                            if (!memory_.ReadFreshBytes(sample.Object, &vtable, sizeof(vtable)).Ok())
                                return ObjectWitnessRecheckFailure::VtableReadFailed;
                            if (vtable == 0)
                                return ObjectWitnessRecheckFailure::VtableNull;
                            if (!memory_.ReadFreshBytes(vtable, &function, sizeof(function)).Ok())
                                return ObjectWitnessRecheckFailure::FunctionReadFailed;
                            if (function == 0)
                                return ObjectWitnessRecheckFailure::FunctionNull;
                            if (!memory_.IsExecutable(function, sizeof(uintptr_t)))
                                return ObjectWitnessRecheckFailure::FunctionNotExecutable;
                        }
                        return ObjectWitnessRecheckFailure::None;
                    };
                    auto candidate = result.NameStores[witness.ContractIndex];
                    candidate.NamePool = witness.Fields;
                    candidate.Evidence.insert(candidate.Evidence.end(), witness.Evidence.begin(), witness.Evidence.end());
                    candidate.State = ContractState::Observed;
                    ++poolObjectWitnessRecheckAttempts;
                    const ObjectWitnessRecheckFailure objectWitnessFailure = validateObjectWitnesses();
                    if (objectWitnessFailure != ObjectWitnessRecheckFailure::None)
                    {
                        ++poolWitnessRejections[std::string("object_recheck_") +
                                                ObjectWitnessRecheckFailureName(objectWitnessFailure)];
                        continue;
                    }
                    const uint64_t generation = memory_.AddressSpaceGeneration();
                    NameValidationOptions confirmationOptions;
                    confirmationOptions.PoolObjectWitnesses = witness.Objects;
                    confirmationOptions.PoolObjectsTested = witness.ObjectsTested;
                    confirmationOptions.PoolUObjectNameOffset = witness.UObjectNameOffset;
                    confirmationOptions.PoolInternalIndexOffset = witness.InternalIndexOffset;
                    confirmationOptions.PoolNarrowPrefixWitnesses = witness.KnownNarrowPrefix;
                    ++poolFinalValidationAttempts;
                    NameValidation confirmed = ValidateNameStoreAt(memory_, candidate, observed.Root,
                                                                   witness.ContractIndex, confirmationOptions);
                    std::string finalRejectReason;
                    if (!confirmed.IsBindable())
                    {
                        finalRejectReason = "final_validation_not_bindable";
                        const std::string failureDetail = DiagnosticToken(confirmed.Failure) + ":" +
                                                          DiagnosticToken(confirmed.FailureDetail);
                        if (!finalValidatorFailureDetails.contains(failureDetail) &&
                            finalValidatorFailureDetails.size() >= 16)
                            ++finalValidatorFailureDetails["other"];
                        else
                            ++finalValidatorFailureDetails[failureDetail];
                    }
                    else if (confirmed.Root != observed.Root)
                        finalRejectReason = "final_root_mismatch";
                    else if (confirmed.Block0 != observed.Block0)
                        finalRejectReason = "final_block0_mismatch";
                    else if (!observed.ProvisionalPool->BoundaryReadable)
                        finalRejectReason = "provisional_boundary_unreadable";
                    else if (confirmed.CurrentBlock != observed.ProvisionalPool->CurrentBlock)
                        finalRejectReason = "final_current_block_mismatch";
                    else if (confirmed.ByteCursor != observed.ProvisionalPool->ByteCursor)
                        finalRejectReason = "final_byte_cursor_mismatch";
                    else if (confirmed.CurrentBlockOffset != observed.ProvisionalPool->CurrentBlockOffset)
                        finalRejectReason = "final_current_block_offset_mismatch";
                    else if (confirmed.ByteCursorOffset != observed.ProvisionalPool->ByteCursorOffset)
                        finalRejectReason = "final_byte_cursor_offset_mismatch";
                    else if (memory_.AddressSpaceGeneration() != generation)
                        finalRejectReason = "final_generation_changed_before_decoder_check";
                    else if (!confirmed.Decoder)
                        finalRejectReason = "final_decoder_missing";
                    else if (confirmed.Decoder->Family != witness.Decoder.Family)
                        finalRejectReason = "final_decoder_family_mismatch";
                    else if (confirmed.Decoder->Key != witness.Decoder.Key)
                        finalRejectReason = "final_decoder_key_mismatch";
                    else
                    {
                        ++poolObjectWitnessRecheckAttempts;
                        const ObjectWitnessRecheckFailure finalObjectFailure = validateObjectWitnesses();
                        if (finalObjectFailure != ObjectWitnessRecheckFailure::None)
                            finalRejectReason = std::string("final_object_recheck_") +
                                                ObjectWitnessRecheckFailureName(finalObjectFailure);
                        else if (memory_.AddressSpaceGeneration() != generation)
                            finalRejectReason = "final_generation_changed_after_object_recheck";
                    }
                    if (!finalRejectReason.empty())
                    {
                        ++poolWitnessRejections[finalRejectReason];
                        continue;
                    }
                    candidate.State = ContractState::Validated;
                    const bool insertedContract = pendingPoolContracts.insert(witness.ContractIndex).second;
                    const bool insertedPromotion = pendingPoolPromotions.emplace(
                                                                            witness.ContractIndex,
                                                                            std::make_pair(std::move(candidate), std::move(confirmed)))
                                                       .second;
                    const bool insertedWitness = pendingPoolWitnesses.emplace(witness.ContractIndex, witness).second;
                    if (!insertedContract || !insertedPromotion || !insertedWitness)
                        ++poolWitnessRejections["pending_duplicate_contract"];
                }
            }
            if (!nameScanCompleteWithoutPoolWitnesses)
                ++poolWitnessRejections["closure_base_scan_incomplete"];
            if (provisionalPoolWitnessRequired && provisionalPoolContracts.empty())
                ++poolWitnessRejections["closure_required_without_provisional_contract"];
            if (provisionalPoolWitnessRequired)
            {
                for (const size_t contractIndex : provisionalPoolContracts)
                {
                    if (!pendingPoolContracts.contains(contractIndex))
                        ++poolWitnessRejections["closure_required_contract_not_pending"];
                }
                for (const size_t contractIndex : pendingPoolContracts)
                {
                    if (!provisionalPoolContracts.contains(contractIndex))
                        ++poolWitnessRejections["closure_unexpected_pending_contract"];
                }
            }
            const bool provisionalPoolsResolved = !provisionalPoolWitnessRequired ||
                                                  (!provisionalPoolContracts.empty() &&
                                                   pendingPoolContracts == provisionalPoolContracts);
            const bool promotionSetClosed = nameScanCompleteWithoutPoolWitnesses && provisionalPoolsResolved;
            if (!promotionSetClosed)
                ++poolWitnessRejections["promotion_set_not_closed"];
            if (!provisionalPoolWitnessRequired && !provisionalPoolContracts.empty())
                ++poolWitnessRejections["closure_required_flag_missing_for_provisional_contracts"];
            if (promotionSetClosed)
            {
                for (auto &[contractIndex, promotion] : pendingPoolPromotions)
                {
                    result.NameStores[contractIndex] = std::move(promotion.first);
                    result.NameValidations[contractIndex] = std::move(promotion.second);
                    confirmedPoolContracts.insert(contractIndex);
                    const auto &witness = pendingPoolWitnesses.at(contractIndex);
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_WITNESS",
                         "status=validated root=" + common::Hex(witness.Root) +
                             " witness_mode=" + std::string(witness.IndexOnly ? "index-only" : "mixed-width") +
                             " object_root=" + common::Hex(witness.ObjectRoot) +
                             " name_offset=" + std::to_string(witness.UObjectNameOffset) +
                             " blocks_bit=" + std::to_string(witness.Fields.BlocksBit) +
                             " entry_stride=" + std::to_string(witness.Fields.EntryStride) +
                             " wide_mask=" + std::to_string(witness.Fields.WideMask) +
                             " names=" + std::to_string(witness.NamesResolved) +
                             " unique_names=" + std::to_string(witness.UniqueNames) +
                             " blocks=" + std::to_string(witness.BlocksWitnessed) +
                             " narrow=" + std::to_string(witness.NarrowEntries) +
                             " wide=" + std::to_string(witness.WideEntries) +
                             " fresh_confirmed=1"});
                }
            }
            result.Coverage.NameScanComplete = promotionSetClosed;
            if (provisionalPoolWitnessRequired || !provisionalPoolContracts.empty() ||
                objectScan.NamePoolWitnessStats.ProvisionalPoolValidationsSeen != 0 ||
                objectScan.CalibrationsSkippedForProvisionalPool != 0 ||
                !objectScan.NamePoolWitnesses.empty() || !nameScanCompleteWithoutPoolWitnesses)
            {
                std::string freshFailureCounts;
                const size_t offsetSummaryCount = objectScan.NamePoolWitnessStats.NameOffsets.size();
                const size_t offsetSummaryLogCount = std::min<size_t>(offsetSummaryCount, 16);
                for (size_t index = 1; index < objectScan.NamePoolWitnessStats.FreshFailureCounts.size(); ++index)
                {
                    const uint64_t count = objectScan.NamePoolWitnessStats.FreshFailureCounts[index];
                    if (count == 0)
                        continue;
                    if (!freshFailureCounts.empty())
                        freshFailureCounts += ",";
                    freshFailureCounts +=
                        std::string(NamePoolWitnessFreshFailureName(static_cast<NamePoolWitnessFreshFailure>(index))) +
                        ":" + std::to_string(count);
                }
                if (freshFailureCounts.empty())
                    freshFailureCounts = "none";
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info,
                     "ANALYSIS_NAME_POOL_WITNESS_SEARCH",
                     "search_invocations=" + std::to_string(objectScan.NamePoolWitnessStats.SearchInvocations) +
                         " searches_started=" + std::to_string(objectScan.NamePoolWitnessStats.SearchesStarted) +
                         " invocations_without_eligible_pool=" +
                         std::to_string(objectScan.NamePoolWitnessStats.InvocationsWithoutEligiblePool) +
                         " pool_validations_seen=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ProvisionalPoolValidationsSeen) +
                         " pool_without_decoder=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolValidationsWithoutDecoder) +
                         " pool_without_usable_root=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolValidationsWithoutUsableRoot) +
                         " pool_without_blocks_address=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolValidationsWithoutBlocksAddress) +
                         " eligible_pool_contracts=" +
                         std::to_string(objectScan.NamePoolWitnessStats.EligiblePoolContracts) +
                         " pool_without_blocks=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolContractsWithoutBlocks) +
                         " invalid_observation_shape=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolContractsWithInvalidObservationShape) +
                         " pool_without_prefix_compatible_wide_mask=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolContractsWithoutPrefixCompatibleWideMask) +
                         " pool_without_boundary=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolContractsWithoutBoundary) +
                         " pool_without_valid_stride=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolContractsWithoutValidStride) +
                         " prefix_stride_rejections=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolStridesRejectedByKnownNarrowPrefix) +
                         " pools_without_prefix_compatible_stride=" +
                         std::to_string(objectScan.NamePoolWitnessStats.PoolContractsWithoutPrefixCompatibleStride) +
                         " incomplete_field_shapes=" +
                         std::to_string(objectScan.NamePoolWitnessStats.IncompleteFieldShapes) +
                         " insufficient_object_samples=" +
                         std::to_string(objectScan.NamePoolWitnessStats.InsufficientObjectSamples) +
                         " skipped_internal_index_offsets=" +
                         std::to_string(objectScan.NamePoolWitnessStats.OffsetsSkippedForInternalIndex) +
                         " candidate_budget_exhaustions=" +
                         std::to_string(objectScan.NamePoolWitnessStats.CandidateBudgetExhaustions) +
                         " wide_masks_rejected_by_narrow_prefix=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideMasksRejectedByKnownNarrowPrefix) +
                         " wide_masks_compatible_with_narrow_prefix=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideMasksCompatibleWithKnownNarrowPrefix) +
                         " combinations_tested=" +
                         std::to_string(objectScan.NamePoolWitnessStats.CandidateCombinationsTested) +
                         " combinations_rejected=" +
                         std::to_string(objectScan.NamePoolWitnessStats.CandidateCombinationsRejected) +
                         " passed_evidence_gates=" +
                         std::to_string(objectScan.NamePoolWitnessStats.CandidatesPassedEvidenceGates) +
                         " field_read_failures=" +
                         std::to_string(objectScan.NamePoolWitnessStats.NameFieldReadFailures) +
                         " invalid_name_ids=" +
                         std::to_string(objectScan.NamePoolWitnessStats.InvalidNameIds) +
                         " name_id_resolve_failures=" +
                         std::to_string(objectScan.NamePoolWitnessStats.NameIdResolveFailures) +
                         " resolve_block_boundary=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveBlockOrBoundaryFailures) +
                         " resolve_block_pointer=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveBlockPointerFailures) +
                         " resolve_entry_address=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveEntryAddressFailures) +
                         " resolve_header_read=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveHeaderReadFailures) +
                         " resolve_entry_bounds=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveEntryBoundsFailures) +
                         " resolve_text_address=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveTextAddressFailures) +
                         " resolve_text_decode=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveTextReadOrDecodeFailures) +
                         " resolve_wide_validation=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveWideTextValidationFailures) +
                         " resolve_narrow_validation=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ResolveNarrowTextValidationFailures) +
                         " reject_resolved=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectResolvedCoverage) +
                         " reject_unique=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectUniqueNames) +
                         " reject_blocks=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectBlockCoverage) +
                         " reject_narrow=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectNarrowEntries) +
                         " reject_wide=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectWideEntries) +
                         " reject_anchor=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectIndependentAnchor) +
                         " reject_index_alias=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectInternalIndexAlias) +
                         " reject_supplemental_name=" +
                         std::to_string(objectScan.NamePoolWitnessStats.RejectSupplementalNameContradiction) +
                         " wide_search_eligible=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideSearchEligibleCandidates) +
                         " wide_search_skipped=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideSearchCandidatesSkipped) +
                         " wide_search_slots=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideSearchSlotsScanned) +
                         " wide_search_reads=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideSearchReadOperations) +
                         " wide_search_records=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WideSearches.size()) +
                         " fresh_attempts=" +
                         std::to_string(objectScan.NamePoolWitnessStats.FreshConfirmationAttempts) +
                         " fresh_failures=" +
                         std::to_string(objectScan.NamePoolWitnessStats.FreshConfirmationFailures) +
                         " fresh_read_budget_aborts=" +
                         std::to_string(objectScan.NamePoolWitnessStats.FreshConfirmationReadBudgetAborts) +
                         " fresh_failure_reasons=" + freshFailureCounts +
                         " search_read_budget_aborts=" +
                         std::to_string(objectScan.NamePoolWitnessStats.SearchReadBudgetAborts) +
                         " generation_changes=" +
                         std::to_string(objectScan.NamePoolWitnessStats.SearchGenerationChanges) +
                         " witness_construction_failures=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WitnessConstructionFailures) +
                         " uobject_name_conflicts=" +
                         std::to_string(objectScan.NamePoolWitnessStats.UObjectNameConflicts) +
                         " validation_lookup_misses=" +
                         std::to_string(objectScan.NamePoolWitnessStats.ValidationLookupMisses) +
                         " multiple_witness_calibrations=" +
                         std::to_string(objectScan.NamePoolWitnessStats.MultipleWitnessCalibrations) +
                         " witnesses_accepted=" +
                         std::to_string(objectScan.NamePoolWitnessStats.WitnessesAccepted) +
                         " index_only_witnesses_accepted=" +
                         std::to_string(objectScan.NamePoolWitnessStats.IndexOnlyWitnessesAccepted) +
                         " calibrations_skipped_for_pool=" +
                         std::to_string(objectScan.CalibrationsSkippedForProvisionalPool) +
                         " reject_counts_nonexclusive=1" +
                         " provisional_snapshots_total=" + std::to_string(provisionalSnapshotCount) +
                         " provisional_snapshots_logged=" + std::to_string(provisionalPoolDetails.size()) +
                         " near_miss_records_logged=" +
                         std::to_string(objectScan.NamePoolWitnessStats.NearMisses.size()) +
                         " name_offsets_total=" + std::to_string(offsetSummaryCount) +
                         " name_offsets_logged=" + std::to_string(offsetSummaryLogCount) +
                         " search_complete=" + std::to_string(objectScan.NamePoolWitnessSearchComplete)});
                for (const std::string &detail : provisionalPoolDetails)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_PROVISIONAL",
                         detail});
                }
                for (const NamePoolWideSearchDiagnostics &search : objectScan.NamePoolWitnessStats.WideSearches)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_WIDE_SEARCH",
                         NamePoolWideSearchDetail(search)});
                }
                for (size_t index = 0; index < objectScan.NamePoolWitnessStats.NearMisses.size(); ++index)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_NEAR_MISS",
                         "rank=" + std::to_string(index + 1) + " " +
                             NamePoolNearMissDetail(objectScan.NamePoolWitnessStats.NearMisses[index])});
                }
                std::vector<const NamePoolWitnessOffsetSummary *> rankedOffsets;
                rankedOffsets.reserve(objectScan.NamePoolWitnessStats.NameOffsets.size());
                for (const NamePoolWitnessOffsetSummary &offset : objectScan.NamePoolWitnessStats.NameOffsets)
                {
                    if (offset.HasBestCandidate)
                        rankedOffsets.push_back(&offset);
                }
                const auto failedGateCount = [](uint32_t mask)
                {
                    uint32_t count = 0;
                    while (mask != 0)
                    {
                        count += mask & 1u;
                        mask >>= 1;
                    }
                    return count;
                };
                const auto witnessDeficit = [](const NamePoolWitnessNearMiss &candidate)
                {
                    const uint64_t resolved = candidate.ObjectsTested - candidate.NamesResolved;
                    const uint64_t unique = candidate.MinimumUniqueNames > candidate.UniqueNames
                                                ? candidate.MinimumUniqueNames - candidate.UniqueNames
                                                : 0;
                    const uint64_t blocks = candidate.BlocksWitnessed < 2 ? 2 - candidate.BlocksWitnessed : 0;
                    const uint64_t narrow = candidate.NarrowEntries < 2 ? 2 - candidate.NarrowEntries : 0;
                    const uint64_t wide = candidate.WideEntries < 2 ? 2 - candidate.WideEntries : 0;
                    const uint64_t known = !candidate.WideMaskUniquelyAnchoredByPrefix && candidate.KnownNames < 2
                                               ? 2 - candidate.KnownNames
                                               : 0;
                    const uint64_t aliases = candidate.InternalIndexAliases > candidate.InternalIndexAliasLimit
                                                 ? candidate.InternalIndexAliases - candidate.InternalIndexAliasLimit
                                                 : 0;
                    return resolved + unique + blocks + narrow + wide + known + aliases;
                };
                std::stable_sort(rankedOffsets.begin(), rankedOffsets.end(),
                                 [&](const NamePoolWitnessOffsetSummary *left,
                                     const NamePoolWitnessOffsetSummary *right)
                                 {
                                     const NamePoolWitnessNearMiss &leftCandidate = left->BestCandidate;
                                     const NamePoolWitnessNearMiss &rightCandidate = right->BestCandidate;
                                     const uint32_t leftFailed = failedGateCount(leftCandidate.RejectGateMask);
                                     const uint32_t rightFailed = failedGateCount(rightCandidate.RejectGateMask);
                                     if (leftFailed != rightFailed)
                                         return leftFailed < rightFailed;
                                     const uint64_t leftDeficit = witnessDeficit(leftCandidate);
                                     const uint64_t rightDeficit = witnessDeficit(rightCandidate);
                                     if (leftDeficit != rightDeficit)
                                         return leftDeficit < rightDeficit;
                                     if (leftCandidate.NamesResolved != rightCandidate.NamesResolved)
                                         return leftCandidate.NamesResolved > rightCandidate.NamesResolved;
                                     if (leftCandidate.UniqueNames != rightCandidate.UniqueNames)
                                         return leftCandidate.UniqueNames > rightCandidate.UniqueNames;
                                     if (leftCandidate.BlocksWitnessed != rightCandidate.BlocksWitnessed)
                                         return leftCandidate.BlocksWitnessed > rightCandidate.BlocksWitnessed;
                                     if (leftCandidate.NarrowEntries != rightCandidate.NarrowEntries)
                                         return leftCandidate.NarrowEntries > rightCandidate.NarrowEntries;
                                     if (leftCandidate.WideEntries != rightCandidate.WideEntries)
                                         return leftCandidate.WideEntries > rightCandidate.WideEntries;
                                     if (leftCandidate.KnownNames != rightCandidate.KnownNames)
                                         return leftCandidate.KnownNames > rightCandidate.KnownNames;
                                     if (leftCandidate.InternalIndexAliases != rightCandidate.InternalIndexAliases)
                                         return leftCandidate.InternalIndexAliases < rightCandidate.InternalIndexAliases;
                                     if (leftCandidate.ContractIndex != rightCandidate.ContractIndex)
                                         return leftCandidate.ContractIndex < rightCandidate.ContractIndex;
                                     if (leftCandidate.Root != rightCandidate.Root)
                                         return leftCandidate.Root < rightCandidate.Root;
                                     if (leftCandidate.ObjectRoot != rightCandidate.ObjectRoot)
                                         return leftCandidate.ObjectRoot < rightCandidate.ObjectRoot;
                                     return leftCandidate.UObjectNameOffset < rightCandidate.UObjectNameOffset;
                                 });
                constexpr size_t kMaxLoggedOffsets = 16;
                const size_t loggedOffsets = std::min(rankedOffsets.size(), kMaxLoggedOffsets);
                for (size_t index = 0; index < loggedOffsets; ++index)
                {
                    const NamePoolWitnessOffsetSummary &offset = *rankedOffsets[index];
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_OFFSET",
                         "rank=" + std::to_string(index + 1) +
                             " contract=" + std::to_string(offset.ContractIndex) +
                             " root=" + common::Hex(offset.Root) +
                             " object_root=" + common::Hex(offset.ObjectRoot) +
                             " name_offset=" + std::to_string(offset.UObjectNameOffset) +
                             " combinations=" + std::to_string(offset.CombinationsTested) +
                             " any_resolved=" + std::to_string(offset.CombinationsWithAnyResolvedName) +
                             " fully_resolved=" + std::to_string(offset.CombinationsFullyResolved) +
                             " max_resolved=" + std::to_string(offset.MaximumResolvedNames) +
                             " max_unique=" + std::to_string(offset.MaximumUniqueNames) +
                             " max_blocks=" + std::to_string(offset.MaximumBlocksWitnessed) +
                             " max_narrow_sites=" + std::to_string(offset.MaximumNarrowEntries) +
                             " max_wide_sites=" + std::to_string(offset.MaximumWideEntries) +
                             " max_known=" + std::to_string(offset.MaximumKnownNames) +
                             " best=" + NamePoolNearMissDetail(offset.BestCandidate, false)});
                }
                const bool allProvisionalPoolsConfirmed = !provisionalPoolContracts.empty() &&
                                                          confirmedPoolContracts == provisionalPoolContracts;
                result.Diagnostics.push_back(
                    {promotionSetClosed ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                     "ANALYSIS_NAME_POOL_WITNESS",
                     "status=" + std::string(allProvisionalPoolsConfirmed ? "validated" : (promotionSetClosed ? "closed-no-promotion" : "observed")) +
                         " required_flag=" + std::to_string(provisionalPoolWitnessRequired) +
                         " provisional_candidates=" + std::to_string(provisionalPoolContracts.size()) +
                         " witnesses_seen=" + std::to_string(objectScan.NamePoolWitnesses.size()) +
                         " object_recheck_attempts=" + std::to_string(poolObjectWitnessRecheckAttempts) +
                         " final_validation_attempts=" + std::to_string(poolFinalValidationAttempts) +
                         " pending_candidates=" + std::to_string(pendingPoolContracts.size()) +
                         " confirmed_candidates=" + std::to_string(confirmedPoolContracts.size()) +
                         " base_scan_complete=" + std::to_string(nameScanCompleteWithoutPoolWitnesses) +
                         " search_complete=" + std::to_string(objectScan.NamePoolWitnessSearchComplete) +
                         " witness_ambiguous=" + std::to_string(objectScan.NamePoolWitnessAmbiguous) +
                         " object_contracts_ambiguous=" + std::to_string(objectScan.ContractsAmbiguous) +
                         " address_space_changed=" + std::to_string(objectScan.AddressSpaceChanged) +
                         " promotion_gate_open=" + std::to_string(promotionGateOpen) +
                         " promotion_set_closed=" + std::to_string(promotionSetClosed) +
                         " rejection_counts=" + DiagnosticCounterList(poolWitnessRejections) +
                         " validator_failure_details=" + DiagnosticCounterList(finalValidatorFailureDetails)});
            }
            for (const ::nextdumper::analysis::NamePoolWitness &witness : objectScan.NamePoolWitnesses)
            {
                if (confirmedPoolContracts.contains(witness.ContractIndex))
                    continue;
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_OBSERVATION",
                     "root=" + common::Hex(witness.Root) + " object_root=" + common::Hex(witness.ObjectRoot) +
                         " name_offset=" + std::to_string(witness.UObjectNameOffset) +
                         " blocks_bit=" + std::to_string(witness.Fields.BlocksBit) +
                         " entry_stride=" + std::to_string(witness.Fields.EntryStride) +
                         " wide_mask=" + std::to_string(witness.Fields.WideMask) +
                         " names=" + std::to_string(witness.NamesResolved) +
                         " unique_names=" + std::to_string(witness.UniqueNames) +
                         " blocks=" + std::to_string(witness.BlocksWitnessed) +
                         " narrow=" + std::to_string(witness.NarrowEntries) +
                         " wide=" + std::to_string(witness.WideEntries) +
                         " fresh_confirmed=" + std::to_string(witness.FreshConfirmed)});
            }
            for (const UObjectLayoutContract &contract : objectScan.UObjectLayouts)
            {
                result.UObjectLayouts.push_back(contract);
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_UOBJECT_LAYOUT",
                     "root=" + common::Hex(contract.ObjectRoot) +
                         " name=" + std::to_string(contract.UObject.Name) +
                         " index=" + std::to_string(contract.UObject.InternalIndex) +
                         " class=" + std::to_string(contract.UObject.Class) +
                         " outer=" + std::to_string(contract.UObject.Outer) +
                         " structural_complete=" + std::to_string(contract.UObject.StructuralComplete()) +
                         " complete=" + std::to_string(contract.UObject.Complete()) +
                         " publication_safe=" + std::to_string(contract.PublicationSafe) +
                         " fname_status=" + ContractStateName(contract.FName.State) +
                         " state=" + ContractStateName(contract.State)});
            }
            for (const ObjectArrayContract &contract : objectScan.Contracts)
            {
                result.ObjectArrays.push_back(contract);
                const ObjectArrayFields &fields = contract.ObjectArray;
                const ObjectArrayObservation &observation = contract.Observation;
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_CONTRACT",
                     "target=ObjectArray root=" + common::Hex(contract.Root) +
                         " kind=" + std::string(fields.Fixed ? "fixed" : "chunked") +
                         " count=" + std::to_string(observation.Count) +
                         " max_elements=" + std::to_string(observation.MaxElements) +
                         " chunks=" + std::to_string(observation.Chunks) +
                         " elements_per_chunk=" + std::to_string(fields.ElementsPerChunk) +
                         " item_stride=" + std::to_string(fields.ItemStride) +
                         " item_index=" + std::to_string(fields.ItemIndexOffset) +
                         " field_offsets=" + std::to_string(fields.MaxElementsOffset) + "/" +
                         std::to_string(fields.NumElementsOffset) + "/" +
                         std::to_string(fields.MaxChunksOffset) + "/" +
                         std::to_string(fields.NumChunksOffset) +
                         " objects_offset=" + std::to_string(fields.ObjectsOffset) +
                         " publication_safe=" + std::to_string(contract.PublicationSafe) +
                         " state=" + ContractStateName(contract.State)});
            }
            for (const ObjectSeedEvidence &seed : objectScan.Seeds)
            {
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_SEED",
                     "root=" + common::Hex(seed.Root) + " storage=" + common::Hex(seed.Storage) +
                         " declared=" + std::to_string(seed.DeclaredCount) +
                         " stride=" + std::to_string(seed.ItemStride) +
                         " index=" + std::to_string(seed.ItemIndexOffset) +
                         " chunk_size=" + std::to_string(seed.ElementsPerChunk) +
                         " header=" + std::to_string(seed.HeaderFound) +
                         " sample_count=" + std::to_string(seed.SampleCount) +
                         " sample_min_index=" + std::to_string(seed.SampleMinIndex) +
                         " sample_max_index=" + std::to_string(seed.SampleMaxIndex) +
                         " sample_valid_total=" + std::to_string(seed.SampleValidTotal) +
                         " uobject_offsets=" + std::to_string(seed.NameOffset) + "/" +
                         std::to_string(seed.IndexOffset) + "/" + std::to_string(seed.ClassOffset) + "/" +
                         std::to_string(seed.OuterOffset) + " index_hits=" + std::to_string(seed.IndexHits) +
                         " class_hits=" + std::to_string(seed.ClassHits) +
                         " class_targets=" + std::to_string(seed.ClassTargets) +
                         " class_fixed_points=" + std::to_string(seed.ClassFixedPoints) +
                         " class_meta_classes=" + std::to_string(seed.ClassMetaClasses) +
                         " class_candidates=" + std::to_string(seed.ClassCandidates) +
                         " class_cycles=" + std::to_string(seed.ClassCycles) +
                         " class_cycle_rejections=" + std::to_string(seed.ClassCycleRejections) +
                         " probe_depth_limits=" + std::to_string(seed.FieldDepthLimitHits) +
                         " outer_hits=" + std::to_string(seed.OuterHits) +
                         " outer_unique=" + std::to_string(seed.OuterUnique) +
                         " outer_terminated=" + std::to_string(seed.OuterTerminated) +
                         " outer_candidates=" + std::to_string(seed.OuterCandidates) +
                         " outer_cycles=" + std::to_string(seed.OuterCycles) +
                         " outer_cycle_rejections=" + std::to_string(seed.OuterCycleRejections) +
                         " structural_reads=" + std::to_string(seed.FieldReads) +
                         " structural_probe_read_failures=" + std::to_string(seed.FieldReadFailures) +
                         " structural_snapshot_changes=" + std::to_string(seed.FieldSnapshotChanges) +
                         " structural_budget_exhausted=" + std::to_string(seed.FieldBudgetExhausted) +
                         " structural_search_complete=" + std::to_string(seed.FieldSearchComplete) +
                         " structural_evidence_complete=" + std::to_string(seed.FieldEvidenceComplete) +
                         " calibration=" + seed.CalibrationDetail});
                for (const ObjectOuterCandidateEvidence &candidate : seed.OuterEvidence)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_OUTER_CANDIDATE",
                         "root=" + common::Hex(seed.HeaderRoot) + " offset=" + std::to_string(candidate.Offset) +
                             " null=" + std::to_string(candidate.Nulls) + " hits=" + std::to_string(candidate.Hits) +
                             " targets=" + std::to_string(candidate.Targets) +
                             " terminated=" + std::to_string(candidate.Terminated) +
                             " cycles=" + std::to_string(candidate.Cycles) +
                             " contradictions=" + std::to_string(candidate.Contradictions) +
                             " unresolved=" + std::to_string(candidate.Unresolved) +
                             " type_witnesses=" + std::to_string(candidate.TypeWitnesses) +
                             " shape=" + std::to_string(candidate.Shape) +
                             " package_like_confirmed=" + std::to_string(candidate.PackageLikeConfirmed) +
                             " owner_class=" + common::Hex(candidate.OwnerClass) +
                             " relation_contradicted=" + std::to_string(candidate.RelationContradicted)});
                }
            }
            for (const ObjectStoreEvidence &storeEvidence : objectScan.StoreEvidence)
            {
                std::string refSlots;
                for (const uintptr_t slot : storeEvidence.ReferenceSamples)
                {
                    if (!refSlots.empty())
                        refSlots += ",";
                    refSlots += common::Hex(slot);
                }
                std::string chunkPointers;
                for (const uintptr_t chunk : storeEvidence.ChunkPointers)
                {
                    if (!chunkPointers.empty())
                        chunkPointers += ",";
                    chunkPointers += common::Hex(chunk);
                }
                result.Diagnostics.push_back(
                    {storeEvidence.Result == "contract" ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                     "ANALYSIS_OBJECT_STORE",
                     "order=" + std::to_string(storeEvidence.Order) +
                         " root=" + common::Hex(storeEvidence.Root) +
                         " mode=" + (storeEvidence.Fixed ? "fixed" : "chunked") +
                         " refs=" + std::to_string(storeEvidence.ReferenceCount) +
                         " ref_slots=" + refSlots +
                         " item_stride=" + std::to_string(storeEvidence.ItemStride) +
                         " item_index=" + std::to_string(storeEvidence.ItemIndexOffset) +
                         " prefix=" + std::to_string(storeEvidence.PrefixValid) + "/" +
                         std::to_string(storeEvidence.PrefixTested) +
                         " chunks=" + std::to_string(storeEvidence.ChunkCount) +
                         " chunk_ptrs=" + chunkPointers +
                         " scan_bytes_at_start=" + std::to_string(storeEvidence.FullScanBytesAtStart) +
                         " object_checks_at_start=" + std::to_string(storeEvidence.FullScanObjectChecksAtStart) +
                         " headers=" + std::to_string(storeEvidence.HeaderCount) +
                         " header_evidence=" + std::to_string(storeEvidence.Headers.size()) +
                         " max_count=" + std::to_string(storeEvidence.MaxHeaderCount) +
                         " full_scans=" + std::to_string(storeEvidence.FullScanCount) +
                         " full_scan_reuses=" + std::to_string(storeEvidence.FullScanReuses) +
                         " result=" + storeEvidence.Result});
                for (const ObjectFullScanEvidence &scanEvidence : storeEvidence.FullScans)
                {
                    std::string scanMessage =
                        "store=" + common::Hex(storeEvidence.Root) +
                        " mapping=" + std::to_string(scanEvidence.MappingId) +
                        " elements_per_chunk=" + std::to_string(scanEvidence.ElementsPerChunk) +
                        " reused=" + std::to_string(scanEvidence.Reused) +
                        " requested_bytes=" + std::to_string(scanEvidence.RequestedBytes) +
                        " object_checks=" + std::to_string(scanEvidence.ObjectChecks) +
                        " capacity=" + std::to_string(scanEvidence.Capacity) +
                        " planned_capacity=" + std::to_string(scanEvidence.PlannedCapacity) +
                        " scan_complete=" + std::to_string(scanEvidence.Complete) +
                        " read_failures=" + std::to_string(scanEvidence.ReadFailures) +
                        " tested=" + std::to_string(scanEvidence.Tested) +
                        " valid=" + std::to_string(scanEvidence.Valid) +
                        " empty=" + std::to_string(scanEvidence.Empty) +
                        " invalid=" + std::to_string(scanEvidence.Invalid) +
                        " invalid_between=" + std::to_string(scanEvidence.InvalidBetweenValid) +
                        " derived=" + std::to_string(scanEvidence.DerivedCount) +
                        " nonempty_extent=" + std::to_string(scanEvidence.NonEmptyExtent) +
                        " gates=" + (scanEvidence.GatesPassed ? "passed" : "failed");
                    if (!scanEvidence.GatesPassed)
                        scanMessage += " gate_failure=" + scanEvidence.GateFailure;
                    result.Diagnostics.push_back(
                        {scanEvidence.GatesPassed ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                         "ANALYSIS_OBJECT_FULL_SCAN", std::move(scanMessage)});
                }
                for (const ObjectHeaderEvidence &headerEvidence : storeEvidence.Headers)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_HEADER",
                         "store=" + common::Hex(storeEvidence.Root) +
                             " base=" + common::Hex(headerEvidence.Base) +
                             " objects_offset=" + std::to_string(headerEvidence.ObjectsOffset) +
                             " count=" + std::to_string(headerEvidence.Count) + "@" +
                             std::to_string(headerEvidence.CountOffset) +
                             " count_at_gate=" + std::to_string(headerEvidence.CountAtGate) +
                             " max_chunks=" + std::to_string(headerEvidence.MaxChunks) + "@" +
                             std::to_string(headerEvidence.MaxChunksOffset) +
                             " num_chunks=" + std::to_string(headerEvidence.NumChunks) + "@" +
                             std::to_string(headerEvidence.NumChunksOffset) +
                             " max_elements=" + std::to_string(headerEvidence.MaxElements) + "@" +
                             std::to_string(headerEvidence.MaxElementsOffset) +
                             " capacity=" + std::to_string(headerEvidence.Capacity) +
                             " scan_bytes_left=" + std::to_string(headerEvidence.FullScanBytesLeft) +
                             " object_checks_left=" + std::to_string(headerEvidence.FullScanObjectChecksLeft) +
                             " result=" + ObjectHeaderOutcomeName(headerEvidence.Outcome)});
                }
            }
            if (objectScan.SeedRootsProbed > 0)
            {
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_PROBE",
                     "probed=" + std::to_string(objectScan.SeedRootsProbed) +
                         " chunk_no_storage=" + std::to_string(objectScan.ChunkNoStorage) +
                         " chunk_layout_unresolved=" + std::to_string(objectScan.ChunkLayoutUnresolved) +
                         " chunk_prefix_failed=" + std::to_string(objectScan.ChunkPrefixFailed) +
                         " fixed_layout_unresolved=" + std::to_string(objectScan.FixedLayoutUnresolved) +
                         " fixed_prefix_failed=" + std::to_string(objectScan.FixedPrefixFailed)});
            }

            std::string message = "scanned_bytes=" + std::to_string(objectScan.ScannedBytes) +
                                  " planned_bytes=" + std::to_string(objectScan.PlannedBytes) +
                                  " scan_read_failures=" + std::to_string(objectScan.ScanReadFailures) +
                                  " candidates=" + std::to_string(objectScan.Candidates) +
                                  " discovered_roots=" + std::to_string(objectScan.DiscoveredRoots) +
                                  " storage_roots=" + std::to_string(objectScan.StorageRoots) +
                                  " roots_skipped=" + std::to_string(objectScan.RootsSkipped) +
                                  " seed_roots=" + std::to_string(objectScan.SeedRootsProbed) +
                                  " chunk_stores=" + std::to_string(objectScan.ChunkStores) +
                                  " fixed_stores=" + std::to_string(objectScan.FixedStores) +
                                  " header_candidates=" + std::to_string(objectScan.HeaderCandidates) +
                                  " header_validations=" + std::to_string(objectScan.HeaderValidations) +
                                  " header_overflow_stores=" + std::to_string(objectScan.HeaderOverflowStores) +
                                  " full_scan_budget_hits=" + std::to_string(objectScan.FullScanBudgetHits) +
                                  " full_scans=" + std::to_string(objectScan.FullScanCount) +
                                  " full_scan_requested_bytes=" + std::to_string(objectScan.FullScanRequestedBytes) +
                                  " full_scan_object_checks=" + std::to_string(objectScan.FullScanObjectChecks) +
                                  " storage_mappings=" + std::to_string(objectScan.StorageMappings) +
                                  " header_windows=" + std::to_string(objectScan.HeaderWindows) +
                                  " root_references=" + std::to_string(objectScan.RootReferences) +
                                  " read_operations=" + std::to_string(objectScan.ReadOperations) +
                                  " read_budget_exhausted=" + std::to_string(objectScan.ReadBudgetExhausted) +
                                  " array_read_budget_exhausted=" + std::to_string(objectScan.ObjectArrayReadBudgetExhausted) +
                                  " resource_limit_reached=" + std::to_string(objectScan.ResourceLimitReached) +
                                  " header_validation_incomplete=" + std::to_string(objectScan.HeaderValidationIncomplete) +
                                  " seed_candidates=" + std::to_string(objectScan.SeedCandidates) +
                                  " seeds=" + std::to_string(objectScan.Seeds.size()) +
                                  " seeds_omitted=" + std::to_string(objectScan.SeedsOmitted) +
                                  " contracts=" + std::to_string(objectScan.Contracts.size()) +
                                  " contracts_omitted=" + std::to_string(objectScan.ContractsOmitted) +
                                  " contracts_ambiguous=" + std::to_string(objectScan.ContractsAmbiguous) +
                                  " uobject_layouts=" + std::to_string(objectScan.UObjectLayouts.size()) +
                                  " uobject_layouts_ambiguous=" + std::to_string(objectScan.UObjectLayoutsAmbiguous) +
                                  " structural_reads=" + std::to_string(objectScan.StructuralFieldReads) +
                                  " structural_budget_exhausted=" + std::to_string(objectScan.StructuralBudgetExhausted) +
                                  " structural_validation_incomplete=" + std::to_string(objectScan.StructuralValidationIncomplete) +
                                  " name_evidence=" + std::to_string(!dataNameView.Complete() ? 0 : 1) +
                                  " store_evidence=" + std::to_string(objectScan.StoreEvidence.size()) +
                                  " stores_unlogged=" + std::to_string(objectScan.StoresUnlogged) +
                                  " budget_exhausted=" + std::to_string(objectScan.BudgetExhausted) +
                                  " seed_budget_exhausted=" + std::to_string(objectScan.SeedBudgetExhausted) +
                                  " address_space_changed=" + std::to_string(objectScan.AddressSpaceChanged) +
                                  " array_complete=" + std::to_string(result.Coverage.ObjectArrayScanComplete) +
                                  " complete=" + std::to_string(result.Coverage.ObjectScanComplete);
            if (!objectScan.Error.empty())
                message += " error=" + objectScan.Error;
            result.Diagnostics.push_back(
                {objectScan.Contracts.empty() || !result.Coverage.ObjectScanComplete
                     ? DiagnosticSeverity::Warning
                     : DiagnosticSeverity::Info,
                 objectScan.Contracts.empty() ? "ANALYSIS_OBJECT_SCAN_EMPTY" : "ANALYSIS_OBJECT_SCAN",
                 std::move(message)});
        }

        result.NameStatus = DataDomainStatus(result.NameStores, result.Coverage.NameScanComplete,
                                             nameContractsAmbiguous);
        result.ObjectStatus = DataDomainStatus(result.ObjectArrays, result.Coverage.ObjectArrayScanComplete,
                                               objectContractsAmbiguous);
        result.UObjectStatus = DataDomainStatus(result.UObjectLayouts, result.Coverage.ObjectScanComplete,
                                                objectContractsAmbiguous || uobjectLayoutsAmbiguous);
        const bool anyValidated = result.NameStatus == AnalysisStatus::Validated ||
                                  result.ObjectStatus == AnalysisStatus::Validated ||
                                  result.UObjectStatus == AnalysisStatus::Validated;
        const bool allValidated = result.NameStatus == AnalysisStatus::Validated &&
                                  result.ObjectStatus == AnalysisStatus::Validated &&
                                  result.UObjectStatus == AnalysisStatus::Validated;
        const bool anyObserved = result.NameStatus == AnalysisStatus::Observed ||
                                 result.ObjectStatus == AnalysisStatus::Observed ||
                                 result.UObjectStatus == AnalysisStatus::Observed;
        const bool anyAmbiguous = result.NameStatus == AnalysisStatus::Ambiguous ||
                                  result.ObjectStatus == AnalysisStatus::Ambiguous ||
                                  result.UObjectStatus == AnalysisStatus::Ambiguous;
        const bool anyPartial = result.NameStatus == AnalysisStatus::Partial ||
                                result.ObjectStatus == AnalysisStatus::Partial ||
                                result.UObjectStatus == AnalysisStatus::Partial;
        if (allValidated)
        {
            result.Status = AnalysisStatus::Complete;
            result.Reason = "all-domains-validated";
        }
        else if (anyValidated || anyPartial || (anyObserved && anyAmbiguous))
        {
            result.Status = AnalysisStatus::Partial;
            result.Reason = "domain-evidence-incomplete";
        }
        else if (anyObserved)
        {
            result.Status = AnalysisStatus::Observed;
            result.Reason = "domain-contracts-observed";
        }
        else if (anyAmbiguous)
        {
            result.Status = AnalysisStatus::Ambiguous;
            result.Reason = "domain-contracts-ambiguous";
        }
        else if (imageHeaderReadable)
        {
            result.Status = AnalysisStatus::Unsupported;
            result.Reason = "no-domain-contracts";
        }

        if (result.AddressSpaceChanged || memory_.AddressSpaceGeneration() != addressSpaceGeneration)
        {
            result.AddressSpaceChanged = true;
            result.Status = AnalysisStatus::Partial;
            result.Reason = "address-space-changed";
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_ADDRESS_SPACE_CHANGED",
                                          "Address-space generation changed during analysis; proposals are invalidated."});
        }

        result.Coverage.Complete = imageHeaderReadable && result.Coverage.ObjectScanComplete &&
                                   result.Coverage.NameScanComplete && result.Coverage.CodeScanComplete &&
                                   !result.AddressSpaceChanged;
        return result;
    }
} // namespace nextdumper::analysis
