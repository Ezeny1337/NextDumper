#include "nextdumper/generation/JsonExport.hpp"
#include "nextdumper/ue/ContainerLayout.hpp"
#include "nextdumper/ir/ReflectionLayout.hpp"

#include <algorithm>
#include <iterator>
#include <map>
#include <ostream>
#include <set>
#include <string>

#include "nextdumper/common/Hex.hpp"

namespace nextdumper::generation
{
    using ::nextdumper::common::Hex;

    std::string EscapeJson(std::string_view value)
    {
        static constexpr char hex[] = "0123456789ABCDEF";
        std::string result;
        result.reserve(value.size());
        size_t first = 0;
        for (size_t index = 0; index < value.size(); ++index)
        {
            const auto character = static_cast<unsigned char>(value[index]);
            if (character >= 0x20 && character != '\\' && character != '"')
                continue;
            result.append(value.substr(first, index - first));
            switch (character)
            {
            case '\\':
                result += "\\\\";
                break;
            case '"':
                result += "\\\"";
                break;
            case '\n':
                result += "\\n";
                break;
            case '\r':
                result += "\\r";
                break;
            case '\t':
                result += "\\t";
                break;
            default:
                result += "\\u00";
                result += hex[character >> 4];
                result += hex[character & 0xF];
                break;
            }
            first = index + 1;
        }
        result.append(value.substr(first));
        return result;
    }

    std::string ObjectPackageName(std::string_view fullName)
    {
        // 形如 "<Kind> /<Root>/<Directory...>/<Package>.<Object>"，包名取路径最后一段
        const size_t space = fullName.find(' ');
        if (space == std::string_view::npos)
            return {};
        const std::string_view path = fullName.substr(space + 1);
        if (path.size() < 3 || path.front() != '/')
            return {};
        const size_t nameStart = path.rfind('/');
        if (nameStart == std::string_view::npos || nameStart + 1 >= path.size())
            return {};
        const std::string_view remainder = path.substr(nameStart + 1);
        const size_t nameEnd = remainder.find('.');
        if (nameEnd == std::string_view::npos || nameEnd == 0)
            return {};
        return std::string(remainder.substr(0, nameEnd));
    }

    std::string UnassignedPackageName()
    {
        return "_unassigned";
    }

    ReflectionPartition PartitionReflection(const ir::ReflectionIR &reflection)
    {
        ReflectionPartition result;
        std::map<std::string, size_t> shardByPackage;
        const auto shardFor = [&](std::string package) -> ReflectionPartition::Shard &
        {
            if (package.empty())
                package = UnassignedPackageName();
            const auto existing = shardByPackage.find(package);
            if (existing != shardByPackage.end())
                return result.shards[existing->second];
            shardByPackage.emplace(package, result.shards.size());
            result.shards.push_back({});
            result.shards.back().package = std::move(package);
            return result.shards.back();
        };
        for (size_t index = 0; index < reflection.types.size(); ++index)
        {
            auto &shard = shardFor(ObjectPackageName(reflection.types[index].fullName));
            shard.types.push_back(index);
            shard.properties += reflection.types[index].properties.size();
        }
        for (size_t index = 0; index < reflection.enums.size(); ++index)
            shardFor(ObjectPackageName(reflection.enums[index].fullName)).enums.push_back(index);
        for (const auto &[address, function] : reflection.functions)
        {
            (void)address;
            // 函数自身的全名可能缺失，此时回退到其所属类型的包，避免集中落入未分配分片
            std::string package = ObjectPackageName(function.fullName);
            if (package.empty())
                package = ObjectPackageName(function.outerFullName);
            auto &shard = shardFor(std::move(package));
            shard.functions.push_back(&function);
            shard.properties += function.parameters.size() + function.locals.size();
        }

        // 分片顺序只由包名决定，读端无需依赖写入顺序
        std::vector<size_t> order(result.shards.size());
        for (size_t index = 0; index < order.size(); ++index)
            order[index] = index;
        std::sort(order.begin(), order.end(), [&](size_t left, size_t right)
                  { return result.shards[left].package < result.shards[right].package; });
        std::vector<ReflectionPartition::Shard> sorted;
        sorted.reserve(result.shards.size());
        std::set<std::string> usedFileNames;
        for (size_t index : order)
        {
            auto shard = std::move(result.shards[index]);
            const std::string stem = SanitizeIdentifier(shard.package, "Package");
            std::string fileName = stem + ".json";
            if (!usedFileNames.insert(fileName).second)
            {
                size_t suffix = 1;
                do
                {
                    fileName = stem + "_" + std::to_string(++suffix) + ".json";
                } while (!usedFileNames.insert(fileName).second);
            }
            shard.fileName = std::move(fileName);
            sorted.push_back(std::move(shard));
        }
        result.shards = std::move(sorted);
        return result;
    }

    namespace
    {
        const char *KindName(ir::PropertyKind kind)
        {
            static constexpr const char *names[] = {"Unknown", "Bool", "Byte", "Int8", "Int16", "Int32", "Int64", "UInt16", "UInt32", "UInt64",
                                                    "Float", "Double", "Name", "String", "Text", "Object", "SoftObject", "WeakObject", "LazyObject", "Class", "SoftClass",
                                                    "Struct", "Enum", "Array", "Set", "Map", "Interface", "Delegate", "MulticastDelegate", "FieldPath", "Optional"};
            const auto index = static_cast<size_t>(kind);
            return index < std::size(names) ? names[index] : "Unknown";
        }

        void Strings(std::ostream &stream, const std::vector<std::string> &values)
        {
            stream << '[';
            for (size_t index = 0; index < values.size(); ++index)
            {
                if (index != 0)
                    stream << ',';
                stream << '"' << EscapeJson(values[index]) << '"';
            }
            stream << ']';
        }

        void ContainerStorage(std::ostream &stream, const ir::ContainerStorageIR &storage)
        {
            stream << "{\"allocator\":\"" << ir::ContainerAllocatorKindName(storage.allocator)
                   << "\",\"allocator_status\":\"" << EscapeJson(storage.allocatorStatus)
                   << "\",\"header_status\":\"" << EscapeJson(storage.headerStatus)
                   << "\",\"element_layout_status\":\"" << EscapeJson(storage.layoutStatus)
                   << "\",\"layout_id\":\"" << EscapeJson(storage.layoutId)
                   << "\",\"instance_traversal_validated\":false";
            if (storage.elementStride >= 0)
                stream << ",\"value_offset\":" << storage.valueOffset
                       << ",\"hash_next_offset\":" << storage.hashNextOffset
                       << ",\"hash_index_offset\":" << storage.hashIndexOffset
                       << ",\"set_element_size\":" << storage.setElementSize
                       << ",\"element_alignment\":" << storage.elementAlignment
                       << ",\"element_stride\":" << storage.elementStride;
            stream << '}';
        }

        void TypeReference(std::ostream &stream, const ir::TypeReferenceIR &reference, size_t depth, size_t &remaining)
        {
            if (depth >= 32 || remaining == 0)
            {
                stream << "{\"status\":\"traversal-limit\"}";
                return;
            }
            --remaining;
            // 顶层引用的类型描述与持有它的属性记录完全同值，由父级提供，此处不重复输出
            // 嵌套的 inner/key/value 描述的是不同的类型，必须自带这些字段
            stream << "{\"metadata_address\":\"" << Hex(reference.metadataAddress)
                   << "\",\"immediate_owner\":\"" << Hex(reference.immediateOwner)
                   << "\",\"owner_is_uobject\":" << (reference.ownerIsUObject ? "true" : "false");
            if (depth != 0)
            {
                stream << ",\"array_dim\":" << reference.arrayDim
                       << ",\"kind\":\"" << KindName(reference.kind)
                       << "\",\"class\":\"" << EscapeJson(reference.reflectedClass)
                       << "\",\"element_size\":" << reference.elementSize
                       << ",\"referenced_object\":\"" << Hex(reference.referencedObject)
                       << "\",\"secondary_object\":\"" << Hex(reference.secondaryObject) << '"';
            }
            if (reference.kind == ir::PropertyKind::Class || reference.kind == ir::PropertyKind::SoftClass)
                stream << ",\"class_constraints\":{\"meta_class\":\"" << Hex(reference.referencedObject)
                       << "\",\"property_class\":\"" << Hex(reference.secondaryObject) << "\"}";
            if (!reference.detailsResolved)
                stream << ",\"details_unresolved\":true";
            if (!reference.nodeDetailsResolved)
                stream << ",\"node_details_unresolved\":true";
            if (reference.containerStorage)
            {
                stream << ",\"container_storage\":";
                ContainerStorage(stream, *reference.containerStorage);
            }
            if (!reference.valueStorageCandidates.empty())
            {
                stream << ",\"value_storage\":{\"offsets_consensus\":" << (reference.valueStorage ? "true" : "false")
                       << ",\"layout_id\":\"" << (reference.valueStorage ? EscapeJson(reference.valueStorage->id) : "")
                       << "\",\"targets_expanded\":false,\"candidates\":";
                Strings(stream, reference.valueStorageCandidates);
                stream << '}';
            }
            if (reference.delegateStorage != ir::DelegateStorageKind::None)
                stream << ",\"delegate_storage\":{\"kind\":\"" << ir::DelegateStorageKindName(reference.delegateStorage)
                       << "\",\"bindings_expanded\":false,\"binding_location\":\""
                       << (reference.delegateStorage == ir::DelegateStorageKind::SparseMulticast    ? "external"
                           : reference.delegateStorage == ir::DelegateStorageKind::UnknownMulticast ? "unknown"
                                                                                                    : "field")
                       << "\"}";
            const auto child = [&](const char *name, const std::shared_ptr<ir::TypeReferenceIR> &value)
            {
                if (value)
                {
                    stream << ",\"" << name << "\":";
                    TypeReference(stream, *value, depth + 1, remaining);
                }
            };
            child("inner", reference.inner);
            child("key", reference.key);
            child("value", reference.value);
            stream << '}';
        }

        void Bytes(std::ostream &stream, const std::vector<uint8_t> &bytes)
        {
            constexpr char hex[] = "0123456789abcdef";
            stream << '"';
            for (uint8_t byte : bytes)
                stream << hex[byte >> 4] << hex[byte & 15];
            stream << '"';
        }

        void ValueCapture(std::ostream &stream, const ir::ValueCapture &capture)
        {
            stream << "{\"observations_stable\":" << (capture.observationsStable ? "true" : "false")
                   << ",\"atomic_snapshot\":false,\"observed_ranges\":" << capture.observedRanges
                   << ",\"observed_bytes\":" << capture.observedBytes << ",\"changed_ranges\":" << capture.changedRanges
                   << ",\"unreadable_ranges\":" << capture.unreadableRanges << ",\"read_failures\":" << capture.readFailures
                   << ",\"limit_exceeded\":" << (capture.limitExceeded ? "true" : "false")
                   << ",\"generation_changed\":" << (capture.generationChanged ? "true" : "false");
            if (!capture.failures.empty())
            {
                stream << ",\"read_failure_samples\":[";
                for (size_t index = 0; index < capture.failures.size(); ++index)
                {
                    if (index)
                        stream << ',';
                    const auto &failure = capture.failures[index];
                    stream << "{\"address\":\"" << Hex(failure.address) << "\",\"error\":" << failure.error
                           << ",\"requested\":" << failure.requested << ",\"transferred\":" << failure.transferred << '}';
                }
                stream << ']';
            }
            if (!capture.changes.empty())
            {
                stream << ",\"changes\":[";
                for (size_t index = 0; index < capture.changes.size(); ++index)
                {
                    if (index)
                        stream << ',';
                    const auto &change = capture.changes[index];
                    stream << "{\"address\":\"" << Hex(change.address) << "\",\"size\":" << change.size
                           << ",\"error\":" << change.error << ",\"transferred\":" << change.transferred << ",\"before\":";
                    Bytes(stream, change.before);
                    stream << ",\"after\":";
                    Bytes(stream, change.after);
                    stream << '}';
                }
                stream << ']';
            }
            stream << '}';
        }

        void ContainerValue(std::ostream &stream, const ir::ContainerValue &value)
        {
            stream << "{\"status\":\"" << EscapeJson(value.status) << "\",\"layout_id\":\"" << EscapeJson(value.layoutId)
                   << "\",\"pointer_encoding\":\"" << EscapeJson(value.pointerEncoding)
                   << "\",\"address\":\"" << Hex(value.address) << "\",\"data\":\"" << Hex(value.data)
                   << "\",\"slots\":" << value.slots << ",\"count\":" << value.count << ",\"capacity\":" << value.capacity
                   << ",\"indices_complete\":" << (value.indicesComplete ? "true" : "false")
                   << ",\"element_bytes_complete\":" << (value.elementsComplete ? "true" : "false")
                   << ",\"data_frozen\":" << (value.dataFrozen ? "true" : "false") << ",\"header_bytes\":";
            Bytes(stream, value.header);
            stream << ",\"elements\":[";
            for (size_t index = 0; index < value.elements.size(); ++index)
            {
                if (index)
                    stream << ',';
                const auto &element = value.elements[index];
                stream << "{\"index\":" << element.index << ",\"address\":\"" << Hex(element.address) << "\",\"bytes\":";
                Bytes(stream, element.bytes);
                stream << '}';
            }
            stream << "]}";
        }

        void ValueObservation(std::ostream &stream, const ir::ValueObservation &value, bool includeCapture = true)
        {
            stream << "{\"object\":\"" << Hex(value.objectAddress) << "\",\"class\":\"" << Hex(value.classAddress)
                   << "\",\"owner\":\"" << Hex(value.ownerAddress) << "\",\"property\":\"" << Hex(value.propertyAddress)
                   << "\",\"address\":\"" << Hex(value.address) << "\",\"path\":\"" << EscapeJson(value.path)
                   << "\",\"kind\":\"" << EscapeJson(value.kind) << "\",\"layout_id\":\"" << EscapeJson(value.layoutId)
                   << "\",\"class_default_object\":" << (value.classDefaultObject ? "true" : "false")
                   << ",\"status\":\"" << EscapeJson(value.status) << "\",\"layout_candidates\":";
            Strings(stream, value.layoutCandidates);
            stream << ",\"candidate_statuses\":{";
            bool first = true;
            for (const auto &[id, status] : value.candidateStatuses)
            {
                if (!first)
                    stream << ',';
                first = false;
                stream << '"' << EscapeJson(id) << "\":\"" << EscapeJson(status) << '"';
            }
            stream << "},\"bytes\":";
            Bytes(stream, value.bytes);
            stream << ",\"numbers\":{";
            first = true;
            for (const auto &[key, number] : value.numbers)
            {
                if (!first)
                    stream << ',';
                first = false;
                stream << '"' << EscapeJson(key) << "\":" << number;
            }
            stream << "},\"addresses\":{";
            first = true;
            for (const auto &[key, address] : value.addresses)
            {
                if (!first)
                    stream << ',';
                first = false;
                stream << '"' << EscapeJson(key) << "\":\"" << Hex(address) << '"';
            }
            stream << '}';
            if (value.container)
            {
                stream << ",\"container\":";
                ContainerValue(stream, *value.container);
            }
            stream << ",\"bindings_complete\":" << (value.bindingsComplete ? "true" : "false") << ",\"bindings\":[";
            for (size_t index = 0; index < value.bindings.size(); ++index)
            {
                if (index)
                    stream << ',';
                const auto &binding = value.bindings[index];
                stream << "{\"address\":\"" << Hex(binding.address) << "\",\"object_index\":" << binding.objectIndex
                       << ",\"object_serial\":" << binding.objectSerial << ",\"target\":\"" << Hex(binding.target)
                       << "\",\"target_status\":\"" << EscapeJson(binding.targetStatus)
                       << "\",\"function_name\":\"" << EscapeJson(binding.functionName) << "\"}";
            }
            stream << ']';
            if (includeCapture)
            {
                stream << ",\"capture\":";
                ValueCapture(stream, value.capture);
            }
            else
                stream << ",\"capture_ref\":\"sparse.capture\"";
            stream << '}';
        }

        void LayoutAnalysis(std::ostream &stream, const ir::LayoutAnalysisIR &analysis)
        {
            // 缺失的标志表示其默认值：未分析、类型图不完整、基类范围未知
            stream << "{\"representation\":\"" << ir::LayoutRepresentationName(analysis.representation)
                   << "\",\"base_extent\":" << analysis.baseExtent;
            if (analysis.analyzed)
                stream << ",\"analyzed\":true";
            if (analysis.typeGraphComplete)
                stream << ",\"type_graph_complete\":true";
            if (analysis.baseExtentKnown)
                stream << ",\"base_extent_known\":true";
            stream << ",\"issues\":[";
            for (size_t index = 0; index < analysis.issues.size(); ++index)
            {
                if (index != 0)
                    stream << ',';
                const auto &issue = analysis.issues[index];
                stream << "{\"kind\":\"" << ir::LayoutIssueKindName(issue.kind)
                       << "\",\"severity\":\"" << (issue.affectsCompleteness ? "error" : "info")
                       << "\",\"property_address\":\"" << Hex(issue.propertyAddress)
                       << "\",\"conflicting_address\":\"" << Hex(issue.conflictingAddress)
                       << "\",\"affects_completeness\":" << (issue.affectsCompleteness ? "true" : "false")
                       << ",\"message\":\"" << EscapeJson(issue.message) << "\"}";
            }
            stream << "]}";
        }

        void Property(std::ostream &stream, const ir::PropertyIR &property,
                      const FieldDescriptions *fields = nullptr)
        {
            // 参数语义与完整性的五个标志在类字段上恒为 false，只输出为真的项
            // 缺失即表示 false，读端按默认值处理
            stream << "{\"address\":\"" << Hex(property.address) << "\",\"name\":\"" << EscapeJson(property.name)
                   << "\",\"class\":\"" << EscapeJson(property.reflectedClass) << "\",\"offset\":" << property.offset
                   << ",\"element_size\":" << property.elementSize << ",\"array_dim\":" << property.arrayDim
                   << ",\"storage_size\":" << static_cast<int64_t>(property.elementSize) * property.arrayDim;
            if (ir::IsVirtualProperty(property))
                stream << ",\"has_physical_storage\":false";
            if (property.isParameter)
                stream << ",\"is_parameter\":true";
            if (property.isReturnParameter)
                stream << ",\"is_return_parameter\":true";
            if (property.isOutParameter)
                stream << ",\"is_out_parameter\":true";
            if (property.isReferenceParameter)
                stream << ",\"is_reference_parameter\":true";
            if (property.isConstParameter)
                stream << ",\"is_const_parameter\":true";
            stream << ",\"flags\":\"" << Hex(property.flags) << "\",\"kind\":\"" << KindName(property.type.kind)
                   << "\",\"referenced_object\":\"" << Hex(property.type.referencedObject)
                   << "\",\"secondary_object\":\"" << Hex(property.type.secondaryObject)
                   << "\",\"status\":\"" << ir::ParseStatusName(property.status) << '"';
            if (property.type.kind == ir::PropertyKind::Class || property.type.kind == ir::PropertyKind::SoftClass)
                stream << ",\"class_constraints\":{\"meta_class\":\"" << Hex(property.type.referencedObject)
                       << "\",\"property_class\":\"" << Hex(property.type.secondaryObject) << "\"}";
            if (!property.typeDetailsResolved)
                stream << ",\"type_details_unresolved\":true";
            stream << ",\"type\":";
            size_t remaining = 256;
            TypeReference(stream, property.type, 0, remaining);
            if (fields)
            {
                const auto found = fields->find(property.address);
                if (found != fields->end())
                {
                    const auto &field = found->second;
                    stream << ",\"generation\":{\"type_id\":" << field.typeId
                           << ",\"layout\":\"" << ir::LayoutRepresentationName(field.layout) << '"';
                    if (!field.validBounds)
                        stream << ",\"invalid_bounds\":true";
                    stream << '}';
                }
            }
            if (property.type.kind == ir::PropertyKind::Bool)
                stream << ",\"bool_layout\":{\"field_size\":" << static_cast<unsigned int>(property.boolean.fieldSize)
                       << ",\"byte_offset\":" << static_cast<unsigned int>(property.boolean.byteOffset)
                       << ",\"byte_mask\":" << static_cast<unsigned int>(property.boolean.byteMask)
                       << ",\"field_mask\":" << static_cast<unsigned int>(property.boolean.fieldMask) << '}';
            if (!property.diagnostics.empty())
            {
                stream << ",\"diagnostics\":";
                Strings(stream, property.diagnostics);
            }
            stream << '}';
        }

        void Function(std::ostream &stream, const ir::FunctionIR &function, const FieldDescriptions *fields,
                      const CppSymbols *symbols)
        {
            stream << "{\"address\":\"" << Hex(function.address) << "\",\"name\":\"" << EscapeJson(function.name)
                   << "\",\"full_name\":\"" << EscapeJson(function.fullName)
                   << "\",\"class\":\"" << EscapeJson(function.reflectedClass)
                   << "\",\"outer_address\":\"" << Hex(function.outerAddress)
                   << "\",\"outer_full_name\":\"" << EscapeJson(function.outerFullName)
                   << "\",\"outer_class\":\"" << EscapeJson(function.outerClass)
                   << "\",\"object_flags\":\"" << Hex(function.objectFlags)
                   << '"';
            if (!function.headerReadable)
                stream << ",\"header_unreadable\":true";
            if (function.discoveredFromChildren)
                stream << ",\"discovered_from_children\":true";
            if (function.referencedAsSignature)
                stream << ",\"referenced_as_signature\":true";
            if (function.nativeFlag)
                stream << ",\"native_flag\":true";
            stream << ",\"exec_entry\":\"" << Hex(function.execEntry) << "\",\"exec_entry_rva\":";
            if (function.execEntryRva)
                stream << '"' << Hex(*function.execEntryRva) << '"';
            else
                stream << "null";
            stream << ",\"native_exec_rva\":";
            if (function.nativeExecRva)
                stream << '"' << Hex(*function.nativeExecRva) << '"';
            else
                stream << "null";
            // 三个观察标志通常为真，仅在异常时输出对应的否定项
            stream << ",\"entry_kind\":\"" << function.EntryKind()
                   << "\",\"entry_observation\":{";
            const char *separator = "";
            if (!function.entryReadable)
            {
                stream << "\"unreadable\":true";
                separator = ",";
            }
            if (!function.entryExecutable)
            {
                stream << separator << "\"not_executable\":true";
                separator = ",";
            }
            if (!function.entryInModule)
                stream << separator << "\"outside_module\":true";
            stream << '}'
                   << ",\"flags\":\"" << Hex(function.flags) << "\",\"status\":\"" << ir::ParseStatusName(function.status)
                   << "\",\"num_params\":" << static_cast<unsigned int>(function.numParams) << ",\"param_size\":" << function.paramSize
                   << ",\"return_value_offset\":" << function.returnValueOffset << ",\"header_num_params\":"
                   << static_cast<unsigned int>(function.headerNumParams) << ",\"header_param_size\":" << function.headerParamSize
                   << ",\"derived_num_params\":" << function.derivedNumParams << ",\"derived_param_size\":" << function.derivedParamSize
                   << ",\"default_initializer_count\":" << function.defaultInitializerCount;
            if (!function.parameterSemanticsValid)
                stream << ",\"parameter_semantics_invalid\":true";
            if (!function.parameterSemanticsConsistent)
                stream << ",\"parameter_semantics_inconsistent\":true";
            stream << ",\"parameters\":[";
            for (size_t parameter = 0; parameter < function.parameters.size(); ++parameter)
            {
                if (parameter != 0)
                    stream << ',';
                Property(stream, function.parameters[parameter], fields);
            }
            stream << "],\"locals\":[";
            for (size_t local = 0; local < function.locals.size(); ++local)
            {
                if (local != 0)
                    stream << ',';
                Property(stream, function.locals[local], fields);
            }
            stream << "],\"layout_analysis\":";
            LayoutAnalysis(stream, function.layout);
            if (symbols)
            {
                if (const auto found = symbols->functions.find(function.address); found != symbols->functions.end())
                    stream << ",\"generation\":{\"cpp_name\":\"" << EscapeJson(found->second) << "\"}";
            }
            stream << ",\"layout_conflicts\":";
            Strings(stream, function.layoutConflicts);
            stream << '}';
        }
    } // namespace

    void WriteSchemaIdentityJson(std::ostream &stream, const ::nextdumper::ue::SchemaIdentity &identity)
    {
        stream << "{\"layout_profile_id\":\"" << EscapeJson(identity.layoutProfileId)
               << "\",\"layout_profile_label\":\"" << EscapeJson(identity.layoutProfileLabel)
               << "\",\"layout_version_range\":\"" << EscapeJson(identity.layoutVersionRange)
               << "\",\"canonical_profile_id\":\"" << EscapeJson(identity.canonicalProfileId)
               << "\",\"canonical_profile_label\":\"" << EscapeJson(identity.canonicalProfileLabel)
               << "\",\"canonical_version_range\":\"" << EscapeJson(identity.canonicalVersionRange)
               << "\",\"observed_version\":\"" << EscapeJson(identity.observedVersion)
               << "\",\"selection_reason\":\"" << EscapeJson(identity.selectionReason)
               << "\",\"version_confidence\":\"" << EscapeJson(identity.versionConfidence)
               << "\",\"core_evidence_complete\":" << (identity.coreEvidenceComplete ? "true" : "false")
               << ",\"optional_coverage_complete\":" << (identity.optionalCoverageComplete ? "true" : "false")
               << ",\"layout_score\":" << identity.layoutScore
               << ",\"version_evidence_score\":" << identity.versionEvidenceScore
               << ",\"compatible_profiles\":[";
        for (size_t index = 0; index < identity.compatibleProfiles.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            stream << "\"" << EscapeJson(identity.compatibleProfiles[index]) << "\"";
        }
        stream << "],\"evidence\":[";
        for (size_t index = 0; index < identity.evidence.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const auto &evidence = identity.evidence[index];
            stream << "{\"kind\":\"" << EscapeJson(evidence.kind)
                   << "\",\"observed\":\"" << EscapeJson(evidence.observed)
                   << "\",\"strength\":\"" << ::nextdumper::ue::VersionEvidenceStrengthName(evidence.strength)
                   << "\",\"detail\":\"" << EscapeJson(evidence.detail) << "\"}";
        }
        stream << "]}";
    }

    void WriteStatsJson(std::ostream &stream, const ir::ReflectionStats &stats, std::optional<size_t> opaqueFields)
    {
        stream << "{\"object_slots\":" << stats.objectSlots << ",\"valid_objects\":" << stats.validObjects
               << ",\"parsed_types\":" << stats.parsedTypes << ",\"parsed_enums\":" << stats.parsedEnums
               << ",\"parsed_functions\":" << stats.parsedFunctions << ",\"parsed_properties\":" << stats.parsedProperties
               << ",\"unknown_properties\":" << stats.unknownProperties << ",\"unresolved_type_details\":" << stats.unresolvedTypeDetails
               << ",\"layout_conflicts\":" << stats.layoutConflicts << ",\"skipped_objects\":" << stats.skippedObjects
               << ",\"empty_object_slots\":" << stats.emptyObjectSlots << ",\"object_read_failures\":" << stats.objectReadFailures
               << ",\"class_name_read_failures\":" << stats.classNameReadFailures
               << ",\"skipped_class_default_objects\":" << stats.skippedClassDefaultObjects
               << ",\"skipped_incomplete_objects\":" << stats.skippedIncompleteObjects
               << ",\"object_diagnostic_samples_omitted\":" << stats.objectDiagnosticSamplesOmitted
               << ",\"enum_read_failures\":" << stats.enumReadFailures << ",\"identity_failures\":" << stats.identityFailures
               << ",\"unvisited_objects\":" << stats.unvisitedObjects
               << ",\"failures\":" << stats.failures;
        if (opaqueFields)
            stream << ",\"opaque_fields\":" << *opaqueFields;
        stream << '}';
    }

    void WriteCaptureJson(std::ostream &stream, const ir::CaptureInfo &capture)
    {
        stream << "{\"mode\":\"" << (capture.attempts == 0 ? "not-checked" : "observed-bytes")
               << "\",\"atomic_snapshot\":false,\"observations_stable\":" << (capture.observationsStable ? "true" : "false")
               << ",\"limit_exceeded\":" << (capture.limitExceeded ? "true" : "false")
               << ",\"generation_changed\":" << (capture.generationChanged ? "true" : "false")
               << ",\"observed_ranges\":" << capture.observedRanges << ",\"observed_bytes\":" << capture.observedBytes
               << ",\"allocated_bytes\":" << capture.allocatedBytes
               << ",\"changed_ranges\":" << capture.changedRanges << ",\"unreadable_ranges\":" << capture.unreadableRanges
               << ",\"attempts\":" << capture.attempts
               << ",\"read_failures\":" << capture.readFailures
               << ",\"unfrozen_reads\":" << capture.unfrozenReads
               << ",\"read_failure_samples_omitted\":" << (capture.readFailures > capture.readFailureSamples.size() ? capture.readFailures - capture.readFailureSamples.size() : 0)
               << ",\"read_failure_samples\":[";
        for (size_t index = 0; index < capture.readFailureSamples.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const auto &failure = capture.readFailureSamples[index];
            stream << "{\"address\":\"" << Hex(failure.address) << "\",\"read_error\":" << failure.error
                   << ",\"requested\":" << failure.requested << ",\"transferred\":" << failure.transferred << '}';
        }
        stream << "],\"attempt_history\":[";
        for (size_t index = 0; index < capture.history.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const auto &attempt = capture.history[index];
            stream << "{\"attempt\":" << attempt.number << ",\"elapsed_ms\":" << attempt.elapsedMs
                   << ",\"observed_ranges\":" << attempt.observedRanges << ",\"changed_ranges\":" << attempt.changedRanges
                   << ",\"unreadable_ranges\":" << attempt.unreadableRanges
                   << ",\"limit_exceeded\":" << (attempt.limitExceeded ? "true" : "false")
                   << ",\"generation_changed\":" << (attempt.generationChanged ? "true" : "false")
                   << ",\"count_address\":\"" << Hex(attempt.countAddress) << "\",\"initial_count\":" << attempt.initialCount
                   << ",\"enumerated_count\":" << attempt.enumeratedCount << ",\"final_count\":" << attempt.finalCount
                   << ",\"count_delta\":" << (attempt.finalCount < 0 ? 0 : static_cast<int64_t>(attempt.finalCount) - attempt.initialCount)
                   << ",\"remaining_slots\":" << (attempt.finalCount > attempt.enumeratedCount ? attempt.finalCount - attempt.enumeratedCount : 0)
                   << ",\"tail_rounds\":" << attempt.tailRounds
                   << ",\"additional_types\":" << attempt.additionalTypes << ",\"additional_enums\":" << attempt.additionalEnums
                   << ",\"read_failures\":" << attempt.readFailures
                   << ",\"unfrozen_reads\":" << attempt.unfrozenReads
                   << ",\"failures\":" << attempt.failures << ",\"identity_failures\":" << attempt.identityFailures
                   << ",\"coverage_complete\":" << (attempt.coverageComplete ? "true" : "false")
                   << ",\"reason\":\"" << EscapeJson(attempt.reason) << "\",\"changes\":[";
            for (size_t sample = 0; sample < attempt.changes.size(); ++sample)
            {
                if (sample != 0)
                    stream << ',';
                const auto &change = attempt.changes[sample];
                stream << "{\"address\":\"" << Hex(change.address) << "\",\"size\":" << change.size
                       << ",\"read_error\":" << change.readError << ",\"transferred\":" << change.transferred;
                const auto bytes = [&](const char *name, const std::vector<uint8_t> &value)
                {
                    static constexpr char hex[] = "0123456789ABCDEF";
                    stream << ",\"" << name << "\":\"";
                    for (uint8_t byte : value)
                        stream << hex[byte >> 4] << hex[byte & 15];
                    stream << '"';
                };
                bytes("before_hex", change.before);
                bytes("after_hex", change.after);
                stream << '}';
            }
            stream << "],\"read_failure_samples\":[";
            for (size_t sample = 0; sample < attempt.readFailureSamples.size(); ++sample)
            {
                if (sample != 0)
                    stream << ',';
                const auto &failure = attempt.readFailureSamples[sample];
                stream << "{\"address\":\"" << Hex(failure.address) << "\",\"read_error\":" << failure.error
                       << ",\"requested\":" << failure.requested << ",\"transferred\":" << failure.transferred << '}';
            }
            stream << "],\"diagnostics\":";
            Strings(stream, attempt.diagnostics);
            stream << '}';
        }
        stream << "]}";
    }

    void WritePropertyDiagnosticsJson(std::ostream &stream, const ir::ReflectionIR &reflection)
    {
        struct Sample
        {
            const ir::TypeIR *type;
            const ir::FunctionIR *function;
            const ir::PropertyIR *property;
            const ir::PropertyDetailDiagnostic *detail;
            const char *scope;
        };
        std::map<std::string, size_t> counts;
        std::vector<Sample> samples;
        size_t total = 0;
        size_t unresolvedRoots = 0;
        constexpr size_t kSamplesPerKind = 8;
        std::map<std::string, size_t> sampledPerKind;
        const auto collect = [&](const ir::TypeIR *type, const ir::FunctionIR *function,
                                 const ir::PropertyIR &property, const char *scope)
        {
            unresolvedRoots += property.typeDetailsResolved ? 0u : 1u;
            for (const auto &detail : property.detailDiagnostics)
            {
                ++total;
                const std::string kind = detail.reason + ":" + detail.normalizedClass;
                ++counts[kind];
                auto &sampled = sampledPerKind[kind];
                if (sampled >= kSamplesPerKind)
                    continue;
                ++sampled;
                samples.push_back({type, function, &property, &detail, scope});
            }
        };
        for (const auto &type : reflection.types)
        {
            for (const auto &property : type.properties)
                collect(&type, nullptr, property, "type-field");
        }
        for (const auto &[address, function] : reflection.functions)
        {
            (void)address;
            for (const auto &property : function.parameters)
                collect(nullptr, &function, property, "function-parameter");
            for (const auto &property : function.locals)
                collect(nullptr, &function, property, "function-local");
        }
        stream << "{\"unresolved_roots_in_ir\":" << unresolvedRoots << ",\"total\":" << total
               << ",\"records_exported\":" << samples.size()
               << ",\"records_omitted\":" << (total - samples.size())
               << ",\"samples_per_kind\":" << kSamplesPerKind
               << ",\"counts_by_reason_and_class\":{";
        bool first = true;
        for (const auto &[reason, count] : counts)
        {
            if (!first)
                stream << ',';
            first = false;
            stream << '"' << EscapeJson(reason) << "\":" << count;
        }
        stream << "},\"records\":[";
        for (size_t index = 0; index < samples.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const Sample &sample = samples[index];
            const auto &detail = *sample.detail;
            stream << "{\"owner_full_name\":\"" << EscapeJson(sample.function ? sample.function->fullName : sample.type->fullName)
                   << "\",\"owner_address\":\"" << Hex(sample.function ? sample.function->address : sample.type->address)
                   << "\",\"scope\":\"" << sample.scope << "\",\"root_property\":\"" << EscapeJson(sample.property->name)
                   << "\",\"root_address\":\"" << Hex(sample.property->address)
                   << "\",\"property_name\":\"" << EscapeJson(detail.name)
                   << "\",\"property_address\":\"" << Hex(detail.address)
                   << "\",\"property_class_address\":\"" << Hex(detail.classAddress)
                   << "\",\"property_next_address\":\"" << Hex(detail.nextAddress)
                   << "\",\"header_available\":" << (detail.headerAvailable ? "true" : "false")
                   << ",\"immediate_owner\":\"" << Hex(detail.immediateOwner)
                   << "\",\"owner_is_uobject\":" << (detail.ownerIsUObject ? "true" : "false")
                   << ",\"property_class\":\"" << EscapeJson(detail.reflectedClass)
                   << "\",\"normalized_class\":\"" << EscapeJson(detail.normalizedClass)
                   << "\",\"reason\":\"" << EscapeJson(detail.reason)
                   << "\",\"details_status\":\"" << EscapeJson(detail.detailsStatus)
                   << "\",\"offset\":" << detail.offset << ",\"element_size\":" << detail.elementSize
                   << ",\"array_dim\":" << detail.arrayDim << ",\"flags\":\"" << Hex(detail.flags)
                   << "\",\"referenced_address\":\"" << Hex(detail.referencedAddress)
                   << "\",\"secondary_address\":\"" << Hex(detail.secondaryAddress)
                   << "\"";
            if (!detail.inferredPropertyFamily.empty())
                stream << ",\"inferred_property_family\":\"" << EscapeJson(detail.inferredPropertyFamily)
                       << "\",\"object_class_metadata_address\":\"" << Hex(detail.objectClassMetadataAddress)
                       << "\",\"object_class_metadata_status\":\"" << EscapeJson(detail.objectClassMetadataStatus)
                       << "\",\"object_class_metadata_name\":\"" << EscapeJson(detail.objectClassMetadataName) << '"';
            if (!detail.fieldClassHierarchyStatus.empty())
            {
                stream << ",\"field_class_hierarchy\":{\"status\":\""
                       << EscapeJson(detail.fieldClassHierarchyStatus) << "\",\"classes\":[";
                for (size_t classIndex = 0; classIndex < detail.fieldClassHierarchy.size(); ++classIndex)
                {
                    if (classIndex != 0)
                        stream << ',';
                    const auto &fieldClass = detail.fieldClassHierarchy[classIndex];
                    stream << "{\"address\":\"" << Hex(fieldClass.address)
                           << "\",\"name\":\"" << EscapeJson(fieldClass.name)
                           << "\",\"id\":\"" << Hex(fieldClass.id)
                           << "\",\"cast_flags\":\"" << Hex(fieldClass.castFlags)
                           << "\",\"class_flags\":\"" << Hex(fieldClass.classFlags)
                           << "\",\"super_class\":\"" << Hex(fieldClass.superClass) << "\"}";
                }
                stream << "]}";
            }
            stream << ",\"referenced_class\":\"" << EscapeJson(detail.referencedClass)
                   << "\",\"secondary_class\":\"" << EscapeJson(detail.secondaryClass)
                   << "\",\"object_property_class_null\":" << (detail.objectPropertyClassNull ? "true" : "false")
                   << ",\"object_property_class_pointer_address\":\"" << Hex(detail.objectPropertyClassPointerAddress) << "\""
                   << ",\"bool_layout\":{\"field_size\":" << static_cast<unsigned int>(detail.boolean.fieldSize)
                   << ",\"byte_offset\":" << static_cast<unsigned int>(detail.boolean.byteOffset)
                   << ",\"byte_mask\":" << static_cast<unsigned int>(detail.boolean.byteMask)
                   << ",\"field_mask\":" << static_cast<unsigned int>(detail.boolean.fieldMask) << "},\"reads\":[";
            for (size_t readIndex = 0; readIndex < detail.reads.size(); ++readIndex)
            {
                if (readIndex != 0)
                    stream << ',';
                const auto &read = detail.reads[readIndex];
                stream << "{\"member\":\"" << EscapeJson(read.member) << "\",\"selected_offset\":" << read.offset
                       << ",\"address\":\"" << Hex(read.address) << "\",\"raw_value\":\"" << Hex(read.rawValue)
                       << "\",\"read_error\":" << read.error << ",\"requested\":" << read.requested
                       << ",\"transferred\":" << read.transferred << ",\"status\":\"" << EscapeJson(read.status) << "\"}";
            }
            stream << "],\"messages\":";
            Strings(stream, sample.property->diagnostics);
            stream << '}';
        }
        stream << "]}";
    }

    void WriteDelegateDiagnosticsJson(std::ostream &stream, const ir::ReflectionIR &reflection)
    {
        const size_t exported = static_cast<size_t>(std::count_if(
            reflection.delegateSignatures.begin(), reflection.delegateSignatures.end(),
            [](const auto &signature)
            { return signature.exported; }));
        stream << "{\"referenced\":" << reflection.delegateSignatures.size()
               << ",\"exported\":" << exported << ",\"missing_definitions\":"
               << (reflection.delegateSignatures.size() - exported) << ",\"counts_by_definition_status\":{";
        std::map<std::string, size_t> statuses;
        for (const auto &signature : reflection.delegateSignatures)
            ++statuses[signature.definitionStatus];
        bool first = true;
        for (const auto &[status, count] : statuses)
        {
            if (!first)
                stream << ',';
            first = false;
            stream << '"' << EscapeJson(status) << "\":" << count;
        }
        stream << "},\"records\":[";
        for (size_t index = 0; index < reflection.delegateSignatures.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const auto &signature = reflection.delegateSignatures[index];
            stream << "{\"address\":\"" << Hex(signature.address)
                   << "\",\"outer\":\"" << Hex(signature.outerAddress)
                   << "\",\"exported\":" << (signature.exported ? "true" : "false")
                   << ",\"owner_exported\":" << (signature.ownerExported ? "true" : "false")
                   << ",\"found_in_children\":" << (signature.foundInChildren ? "true" : "false")
                   << ",\"children_root_readable\":" << (signature.childrenRootReadable ? "true" : "false")
                   << ",\"children_status\":" << signature.childrenStatus
                   << ",\"definition_status\":\"" << EscapeJson(signature.definitionStatus)
                   << "\",\"discovery\":\"" << EscapeJson(signature.discovery) << '"';
            if (signature.childrenRootReadable)
                stream << ",\"children_root\":\"" << Hex(signature.childrenRoot) << '"';
            if (!signature.exported)
                stream << ",\"full_name\":\"" << EscapeJson(signature.fullName)
                       << "\",\"class\":\"" << EscapeJson(signature.reflectedClass)
                       << "\",\"outer_class\":\"" << EscapeJson(signature.outerClass)
                       << "\",\"outer_full_name\":\"" << EscapeJson(signature.outerFullName)
                       << "\",\"outer_readable\":" << (signature.outerReadable ? "true" : "false");
            stream << '}';
        }
        stream << "]}";
    }

    void WriteContainerStorageJson(std::ostream &stream, const ir::ReflectionIR &reflection)
    {
        stream << "{\"metadata_coverage\":\"all-visited-nodes\",\"metadata_location\":\"property.type.container_storage (including nested nodes)\",\"instance_traversal_validated\":false,\"instance_evidence_ref\":\"runtime_value_evidence\",\"max_raw_observations\":512,\"max_normal_owners_per_shape\":2,\"max_normal_log_samples_per_class\":8,\"exceptional_fields\":\"individual-within-global-budget\",\"max_raw_candidates\":8192,\"priority\":\"final-representation-gaps-first\",\"sparse_check\":\"conditional-formula-with-recorded-alignment-and-pair-extent\",\"source_layouts\":[";
        bool firstLayout = true;
        for (bool memoryImage : {false, true})
            for (auto kind : {ir::PropertyKind::Array, ir::PropertyKind::Set})
                if (const auto layout = memoryImage ? ::nextdumper::ue::DescribeMemoryImageContainer(kind, reflection.containerPointerWidth)
                                                    : ::nextdumper::ue::DescribeHeapContainer(kind, reflection.containerPointerWidth))
                {
                    if (!firstLayout)
                        stream << ',';
                    firstLayout = false;
                    stream << "{\"id\":\"" << layout->id << "\",\"size\":" << layout->size
                           << ",\"alignment\":" << layout->alignment << ",\"offsets\":{";
                    for (size_t index = 0; index < layout->offsets.size(); ++index)
                    {
                        if (index != 0)
                            stream << ',';
                        stream << '"' << layout->offsets[index].first << "\":" << layout->offsets[index].second;
                    }
                    stream << "}}";
                }
        const auto counts = [&](const char *name, const auto &values)
        {
            stream << ",\"" << name << "\":{";
            bool firstValue = true;
            for (const auto &[key, value] : values)
            {
                if (!firstValue)
                    stream << ',';
                firstValue = false;
                stream << '"' << EscapeJson(key) << "\":" << value;
            }
            stream << '}';
        };
        stream << ']';
        stream << ",\"raw_accounting_valid\":" << (reflection.containerEvidenceAccountingValid ? "true" : "false");
        counts("allocator_counts", reflection.containerAllocatorCounts);
        counts("header_status_counts", reflection.containerHeaderCounts);
        counts("element_layout_status_counts", reflection.containerElementLayoutCounts);
        stream << ",\"candidates_by_class\":{";
        bool first = true;
        for (const auto &[kind, count] : reflection.containerStorageCandidates)
        {
            if (!first)
                stream << ',';
            first = false;
            stream << '"' << EscapeJson(kind) << "\":" << count;
        }
        stream << "},\"not_observed_by_reason\":{";
        first = true;
        for (const auto &[reason, count] : reflection.containerStorageNotObserved)
        {
            if (!first)
                stream << ',';
            first = false;
            stream << '"' << EscapeJson(reason) << "\":" << count;
        }
        stream << "},\"observations\":[";
        for (size_t index = 0; index < reflection.containerStorageObservations.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const auto &observation = reflection.containerStorageObservations[index];
            stream << "{\"property\":\"" << Hex(observation.propertyAddress)
                   << "\",\"owner\":\"" << Hex(observation.ownerAddress)
                   << "\",\"owner_is_uobject\":" << (observation.ownerIsUObject ? "true" : "false")
                   << ",\"name\":\"" << EscapeJson(observation.propertyName)
                   << "\",\"class\":\"" << EscapeJson(observation.propertyClass)
                   << "\",\"member\":\"" << EscapeJson(observation.member)
                   << "\",\"basis\":\"" << EscapeJson(observation.basis)
                   << "\",\"offset\":" << observation.offset << ",\"reference_offset\":" << observation.referenceOffset
                   << ",\"property_data_end\":" << observation.propertyDataEnd << ",\"address\":\"" << Hex(observation.address)
                   << "\",\"storage_size\":" << observation.storageSize << ",\"inner_size\":" << observation.innerSize
                   << ",\"inner_class\":\"" << EscapeJson(observation.innerClass)
                   << "\",\"value_size\":" << observation.valueSize << ",\"value_class\":\"" << EscapeJson(observation.valueClass) << '"'
                   << ",\"readable\":" << (observation.readable ? "true" : "false")
                   << ",\"read_error\":" << observation.readError << ",\"requested\":" << observation.requested
                   << ",\"transferred\":" << observation.transferred
                   << ",\"status\":\"" << EscapeJson(observation.status)
                   << "\",\"sample_reason\":\"" << EscapeJson(observation.sampleReason) << "\",\"bytes\":";
            Bytes(stream, observation.bytes);
            stream << ",\"flag_candidates\":[";
            for (size_t candidate = 0; candidate < observation.flagCandidates.size(); ++candidate)
            {
                if (candidate != 0)
                    stream << ',';
                const auto &flag = observation.flagCandidates[candidate];
                stream << "{\"offset\":" << flag.offset << ",\"width\":" << static_cast<unsigned int>(flag.width)
                       << ",\"raw\":" << flag.raw << ",\"known_value\":" << (flag.knownValue ? "true" : "false")
                       << ",\"basis\":\"" << EscapeJson(flag.basis) << "\",\"width_selected\":false}";
            }
            stream << ']';
            if (observation.sparseFormulaMatches)
                stream << ",\"sparse_formula_matches\":" << (*observation.sparseFormulaMatches ? "true" : "false");
            stream << ",\"storage\":";
            ContainerStorage(stream, observation.storage);
            stream << '}';
        }
        stream << "]}";
    }

    void WriteRuntimeEvidenceJson(std::ostream &stream, const ir::RuntimeEvidence &evidence, bool fullRecords)
    {
        using Limits = ir::RuntimeEvidenceLimits;
        stream << "{\"status\":\"" << EscapeJson(evidence.status) << "\",\"affects_sdk_completeness\":false"
               << ",\"atomic_snapshot\":false,\"coverage\":\"bounded-instance-samples-not-all-values\""
               << ",\"text_contract\":\"outer-header-and-vtable-only; not FText::ToString or current display text\""
               << ",\"weak_contract\":\"slot identity and serial observations; not GC liveness\""
               << ",\"max_object_slots\":" << Limits::kMaxObjectSlots << ",\"max_values\":" << Limits::kMaxValues
               << ",\"max_container_slots\":65536"
               << ",\"max_field_nodes\":" << Limits::kMaxUniqueFieldNodes
               << ",\"field_node_accounting\":\"unique-relevant-property-metadata\""
               << ",\"max_field_nodes_per_class\":" << Limits::kMaxFieldsPerClass
               << ",\"max_cached_fields\":" << Limits::kMaxCachedFields
               << ",\"sampling_policy\":\"storage-category-and-instance-role; inline-and-sparse-separate\""
               << ",\"array_instance_samples\":" << Limits::kArrayInstances
               << ",\"array_default_samples\":" << Limits::kArrayDefaults
               << ",\"other_category_instance_samples\":" << Limits::kOtherInstances
               << ",\"other_category_default_samples\":" << Limits::kOtherDefaults
               << ",\"max_elements_per_container\":8,\"element_preview_bytes\":64"
               << ",\"object_slots\":" << evidence.objectSlots << ",\"scanned_slots\":" << evidence.scannedSlots
               << ",\"scan_complete\":" << (evidence.scanComplete ? "true" : "false")
               << ",\"field_coverage\":\"bounded; scan_complete only covers object-slot enumeration\""
               << ",\"value_records\":" << evidence.values.size();
        const auto counts = [&](const char *name, const auto &values)
        {
            stream << ",\"" << name << "\":{";
            bool first = true;
            for (const auto &[key, value] : values)
            {
                if (!first)
                    stream << ',';
                first = false;
                stream << '"' << EscapeJson(key) << "\":" << value;
            }
            stream << '}';
        };
        counts("status_counts", evidence.statuses);
        counts("skipped_counts", evidence.skipped);
        if (fullRecords)
        {
            stream << ",\"values\":[";
            for (size_t index = 0; index < evidence.values.size(); ++index)
            {
                if (index)
                    stream << ',';
                ValueObservation(stream, evidence.values[index]);
            }
            stream << ']';
        }
        else
            stream << ",\"records_ref\":\"reflection.json/runtime_value_evidence\"";
        const auto &sparse = evidence.sparse;
        stream << ",\"sparse\":{\"symbol\":\"" << EscapeJson(sparse.symbol) << "\",\"address\":\"" << Hex(sparse.address)
               << "\",\"address_meaning\":\"direct-map-storage\",\"source\":\"" << EscapeJson(sparse.source)
               << "\",\"status\":\"" << EscapeJson(sparse.status) << "\",\"enumeration_complete\":"
               << (sparse.enumerationComplete ? "true" : "false") << ",\"records\":" << sparse.delegates.size()
               << ",\"capture\":";
        ValueCapture(stream, sparse.capture);
        stream << ",\"diagnostics\":";
        Strings(stream, sparse.diagnostics);
        if (fullRecords)
        {
            if (sparse.owners)
            {
                stream << ",\"owners\":";
                ContainerValue(stream, *sparse.owners);
            }
            stream << ",\"delegates\":[";
            for (size_t index = 0; index < sparse.delegates.size(); ++index)
            {
                if (index)
                    stream << ',';
                ValueObservation(stream, sparse.delegates[index], false);
            }
            stream << ']';
        }
        stream << "}}";
    }

    void WriteReflectionIndexJson(std::ostream &stream, const ir::ReflectionIR &reflection, const ReflectionIdentity &identity,
                                  const ReflectionPartition &partition, const FieldDescriptions *fields)
    {
        stream << "{\n\"schema_version\":13,\n\"status\":\"" << ir::ParseStatusName(reflection.status)
               << "\",\n\"engine\":\"" << EscapeJson(identity.engine) << "\",\n\"profile\":{\"id\":\"" << EscapeJson(identity.profileId)
               << "\",\"label\":\"" << EscapeJson(identity.profileLabel) << "\",\"version_range\":\"" << EscapeJson(identity.versionRange)
               << "\"}";
        if (identity.schemaIdentity)
        {
            stream << ",\n\"schema_identity\":";
            WriteSchemaIdentityJson(stream, *identity.schemaIdentity);
        }
        stream << ",\n\"stats\":";
        WriteStatsJson(stream, reflection.stats);
        stream << ",\n\"capture\":";
        WriteCaptureJson(stream, reflection.capture);
        stream << ",\n\"diagnostics\":";
        Strings(stream, reflection.diagnostics);
        stream << ",\n\"generation_contract\":{\"purpose\":\"inspection-and-analysis\",\"target_abi_verified\":false,\"authoritative_layout\":\"reflected-size-offset-mask\",\"layout_issues\":\"owner.layout_analysis.issues\"}";
        stream << ",\n\"generation_types\":[";
        std::map<size_t, const CppPropertyType *> generationTypes;
        if (fields)
            for (const auto &[address, field] : *fields)
            {
                (void)address;
                generationTypes.try_emplace(field.typeId, &field.type);
            }
        bool firstGenerationType = true;
        for (const auto &[id, type] : generationTypes)
        {
            if (!firstGenerationType)
                stream << ',';
            firstGenerationType = false;
            stream << "{\"id\":" << id << ",\"semantic_type\":\"" << EscapeJson(type->semanticName)
                   << "\",\"cpp_type\":\"" << EscapeJson(type->name)
                   << "\",\"storage\":\"" << PropertyStorageKindName(type->storage) << "\",\"reason\":\"" << EscapeJson(type->failureReason)
                   << "\",\"reason_path\":\"" << EscapeJson(type->failurePath)
                   << "\",\"semantics_resolved\":" << (type->semanticsResolved ? "true" : "false") << '}';
        }
        stream << "],\n\"value_storage_layouts\":[";
        bool firstValueLayout = true;
        for (const auto &[id, layout] : reflection.valueStorageLayouts)
        {
            if (!firstValueLayout)
                stream << ',';
            firstValueLayout = false;
            stream << "{\"id\":\"" << EscapeJson(id) << "\",\"source_range\":\"" << EscapeJson(layout.sourceRange)
                   << "\",\"size\":" << layout.size << ",\"alignment\":" << layout.alignment << ",\"offsets\":{";
            for (size_t index = 0; index < layout.offsets.size(); ++index)
            {
                if (index)
                    stream << ',';
                stream << '"' << EscapeJson(layout.offsets[index].first) << "\":" << layout.offsets[index].second;
            }
            stream << "}}";
        }
        stream << "],\n\"shards\":[";
        for (size_t index = 0; index < partition.shards.size(); ++index)
        {
            if (index != 0)
                stream << ',';
            const auto &shard = partition.shards[index];
            stream << "{\"package\":\"" << EscapeJson(shard.package)
                   << "\",\"file\":\"reflection/" << EscapeJson(shard.fileName)
                   << "\",\"types\":" << shard.types.size()
                   << ",\"enums\":" << shard.enums.size()
                   << ",\"functions\":" << shard.functions.size()
                   << ",\"properties\":" << shard.properties << '}';
        }
        stream << ']';
        stream << ",\n\"delegate_signatures\":";
        WriteDelegateDiagnosticsJson(stream, reflection);
        stream << ",\n\"container_storage_evidence\":";
        WriteContainerStorageJson(stream, reflection);
        stream << ",\n\"runtime_value_evidence\":";
        WriteRuntimeEvidenceJson(stream, reflection.runtimeEvidence, true);
        stream << "\n}\n";
    }

    void WriteReflectionShardJson(std::ostream &stream, const ir::ReflectionIR &reflection,
                                  const ReflectionPartition::Shard &shard,
                                  const FieldDescriptions *fields, const CppSymbols *symbols)
    {
        stream << "{\n\"schema_version\":13,\n\"package\":\"" << EscapeJson(shard.package) << "\",\n\"types\":[\n";
        for (size_t item = 0; item < shard.types.size(); ++item)
        {
            if (item != 0)
                stream << ",\n";
            const auto &type = reflection.types[shard.types[item]];
            stream << "{\"address\":\"" << Hex(type.address) << "\",\"kind\":\"" << (type.kind == ir::TypeKind::Class ? "Class" : "Struct")
                   << "\",\"name\":\"" << EscapeJson(type.name) << "\",\"full_name\":\"" << EscapeJson(type.fullName)
                   << "\",\"size\":" << type.size << ",\"super\":\"" << Hex(type.superAddress) << "\",\"status\":\""
                   << ir::ParseStatusName(type.status) << '"';
            stream << ",\"min_alignment\":{\"value\":" << type.minAlignment
                   << ",\"status\":\"" << EscapeJson(type.minAlignmentStatus)
                   << "\",\"width_selected\":" << (type.minAlignmentWidthSelected ? "true" : "false");
            if (type.minAlignmentRaw)
                stream << ",\"raw_4_bytes\":" << *type.minAlignmentRaw;
            stream << '}';
            if (symbols)
            {
                const auto &declaration = symbols->types.at(type.address);
                stream << ",\"generation\":{\"cpp_name\":\"" << EscapeJson(declaration.name)
                       << "\",\"layout\":\"" << ir::LayoutRepresentationName(declaration.layout)
                       << "\",\"inherits_base\":" << (declaration.inheritsBase ? "true" : "false")
                       << ",\"declaration_dependency_blocked\":" << (declaration.declarationDependencyBlocked ? "true" : "false")
                       << '}';
            }
            stream << ",\"properties\":[";
            for (size_t property = 0; property < type.properties.size(); ++property)
            {
                if (property != 0)
                    stream << ',';
                Property(stream, type.properties[property], fields);
            }
            stream << "],\"layout_analysis\":";
            LayoutAnalysis(stream, type.layout);
            stream << ",\"layout_conflicts\":";
            Strings(stream, type.layoutConflicts);
            stream << ",\"function_addresses\":[";
            for (size_t address = 0; address < type.functionAddresses.size(); ++address)
            {
                if (address != 0)
                    stream << ',';
                stream << '"' << Hex(type.functionAddresses[address]) << '"';
            }
            stream << "]}";
        }
        stream << "\n],\n\"functions\":[\n";
        for (size_t item = 0; item < shard.functions.size(); ++item)
        {
            if (item != 0)
                stream << ",\n";
            Function(stream, *shard.functions[item], fields, symbols);
        }
        stream << "\n],\n\"enums\":[\n";
        for (size_t item = 0; item < shard.enums.size(); ++item)
        {
            if (item != 0)
                stream << ",\n";
            const auto &enumeration = reflection.enums[shard.enums[item]];
            stream << "{\"address\":\"" << Hex(enumeration.address) << "\",\"name\":\"" << EscapeJson(enumeration.name)
                   << "\",\"full_name\":\"" << EscapeJson(enumeration.fullName) << "\",\"cpp_form\":"
                   << static_cast<unsigned int>(enumeration.cppForm) << ",\"flags\":" << static_cast<unsigned int>(enumeration.flags)
                   << ",\"underlying_type\":" << static_cast<int>(enumeration.underlyingType) << ",\"status\":\""
                   << ir::ParseStatusName(enumeration.status) << "\",\"expected_values\":" << enumeration.expectedValues << ",\"diagnostics\":";
            Strings(stream, enumeration.diagnostics);
            stream << ",\"values\":[";
            for (size_t value = 0; value < enumeration.values.size(); ++value)
            {
                if (value != 0)
                    stream << ',';
                stream << "{\"name\":\"" << EscapeJson(enumeration.values[value].name) << "\",\"value\":" << enumeration.values[value].value << '}';
            }
            stream << "]}";
        }
        stream << "\n]\n}\n";
    }
} // namespace nextdumper::generation
