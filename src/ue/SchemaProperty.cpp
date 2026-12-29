#include "ProbeContext.hpp"

#include <algorithm>
#include <initializer_list>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace nextdumper::ue::schema_probe
{
    bool SchemaProbeContext::ResolvePropertySchema(EngineSchema &schema, SchemaResolutionReport &report) const
    {
        const auto guid = FindObjectByName(schema, names_.guidStruct);
        if (!guid)
        {
            report.failures.push_back("Guid sample is unavailable for property schema");
            return false;
        }
        NameStoreReader names(memory_, binding_.nameRoot.address, binding_.names, binding_.decode,
                              schema.fname, schema.features);

        if (schema.features.useFProperty)
        {
            const uint64_t propertyGeneration = memory_.AddressSpaceGeneration();
            struct PropertySample
            {
                uintptr_t owner = 0;
                uintptr_t address = 0;
                uintptr_t chainHead = 0;
                uintptr_t fieldClassAddress = 0;
                uintptr_t nextAddress = 0;
                uintptr_t encodedOwner = 0;
                uint8_t ownerDiscriminator = 0;
                int32_t ownerIndex = -1;
                int32_t ownerSize = 0;
                std::string ownerName;
                std::string name;
                std::string className;
                std::vector<uint8_t> nameBytes;
                bool ownerIsUObject = false;
                int32_t expectedArrayDim = -1;
                int32_t expectedElementSize = -1;
                int32_t expectedOffsetInternal = -1;
                uint64_t requiredFlags = 0;
            };
            struct ExpectedPropertyField
            {
                int32_t offset = -1;
                int32_t elementSize = -1;
                uint64_t requiredFlags = 0;
            };

            // CoreUObject 的三个基础 noexport 结构均声明了 EditAnywhere 和 SaveGame
            constexpr uint64_t kCoreAnchorPropertyFlags = 0x0000000001000001ull;

            const auto coreFlags = [=](int32_t offset, int32_t elementSize)
            {
                return ExpectedPropertyField{offset, elementSize, kCoreAnchorPropertyFlags};
            };

            std::vector<PropertySample> properties;
            std::unordered_set<uintptr_t> sampledOwners;
            std::unordered_set<uintptr_t> sampledAnchorOwners;
            std::unordered_set<uintptr_t> sampledGenericOwners;
            std::unordered_set<std::string> sampledClasses;
            std::unordered_set<std::string> sampledGenericClasses;
            size_t genericSampleCount = 0;
            ObjectModelReader model(memory_, binding_, schema);
            if (!model.Initialize())
            {
                report.evidenceComplete = false;
                report.failures.push_back("FProperty tuple samples could not initialize the object model");
                return false;
            }

            const auto classIs = [](const std::string &name, std::initializer_list<std::string_view> choices)
            {
                return std::find(choices.begin(), choices.end(), std::string_view(name)) != choices.end();
            };
            const auto primitiveElementSize = [](const std::string &name) -> std::optional<int32_t>
            {
                if (name == "ByteProperty" || name == "Int8Property")
                    return 1;
                if (name == "Int16Property" || name == "UInt16Property")
                    return 2;
                if (name == "IntProperty" || name == "Int32Property" || name == "UInt32Property" ||
                    name == "FloatProperty")
                    return 4;
                if (name == "Int64Property" || name == "UInt64Property" || name == "DoubleProperty")
                    return 8;
                return std::nullopt;
            };
            constexpr size_t kMaxGenericOwnerCandidates = 128;
            constexpr size_t kMaxGenericChainFields = 8192;
            constexpr size_t kMaxGenericFieldsPerOwner = 4096;
            constexpr size_t kMaxGenericObjectSamples = 8192;
            size_t genericFieldNodesScanned = 0;
            size_t incompleteGenericChains = 0;
            const auto collectOwner = [&](uintptr_t owner, const std::string &ownerName, size_t expectedCount,
                                          const auto &expectedField) -> bool
            {
                const auto ownerSize = model.StructSize(owner);
                const auto first = model.StructProperties(owner);
                const auto ownerIndex = model.InternalIndex(owner);
                if (!ownerSize || *ownerSize <= 0 || !first || *first == 0 || !ownerIndex || *ownerIndex < 0)
                {
                    report.evidence.push_back("FProperty tuple owner sample: owner=" + ownerName +
                                              " size=" + (ownerSize ? std::to_string(*ownerSize) : "unreadable") +
                                              " chain=" + (first && *first == 0 ? "empty" : "unreadable") +
                                              " identity=" + (ownerIndex ? std::to_string(*ownerIndex) : "unreadable"));
                    return true;
                }

                const FieldChainResult chain = model.FieldsWithStatus(*first, 64);
                if (!chain.Complete())
                {
                    report.searchComplete = false;
                    report.evidenceComplete = false;
                    report.failures.push_back("FProperty tuple owner chain is incomplete: owner=" + ownerName +
                                              " state=" + std::to_string(static_cast<int>(chain.status)));
                    return false;
                }

                std::vector<PropertySample> ownerProperties;
                std::unordered_set<std::string> namesSeen;
                for (const FieldMetadata &field : chain.fields)
                {
                    if (!IsPropertyFieldKind(field.kind))
                        continue;
                    const auto expected = expectedField(field.name, field.normalizedClassName, *ownerSize);
                    if (!expected)
                        continue;
                    if (!field.ownerIsUObject || field.ownerAddress != owner || !namesSeen.insert(field.name).second)
                    {
                        report.evidence.push_back("FProperty tuple owner sample rejected: owner=" + ownerName +
                                                  " property=" + field.name + " reason=owner-or-name-conflict");
                        ownerProperties.clear();
                        break;
                    }
                    const int32_t expectedOffset = expected->offset;
                    const int32_t expectedElementSize = expected->elementSize;
                    if (expectedElementSize <= 0 || expectedOffset < 0 ||
                        static_cast<int64_t>(expectedOffset) + expectedElementSize > *ownerSize)
                    {
                        report.evidence.push_back("FProperty tuple owner sample rejected: owner=" + ownerName +
                                                  " property=" + field.name + " reason=member-out-of-owner-bounds");
                        ownerProperties.clear();
                        break;
                    }
                    const auto nameAddress = Add(field.address, schema.ffield.name);
                    std::vector<uint8_t> nameBytes(static_cast<size_t>(schema.fname.size));
                    uintptr_t encodedOwner = 0;
                    const auto ownerAddress = Add(field.address, schema.ffield.owner);
                    if (!nameAddress || nameBytes.empty() || !ownerAddress ||
                        !memory_.ReadBytes(*nameAddress, nameBytes.data(), nameBytes.size()).Ok() ||
                        !memory_.Read(*ownerAddress, encodedOwner))
                    {
                        report.evidenceComplete = false;
                        report.failures.push_back("FProperty tuple owner sample identity was unreadable: owner=" +
                                                  ownerName + " property=" + field.name);
                        return false;
                    }
                    uint8_t ownerDiscriminator = 0;
                    if (schema.features.fFieldOwnerEncoding == FFieldOwnerEncoding::ExplicitBoolean)
                    {
                        const auto discriminatorAddress = Add(*ownerAddress, static_cast<int32_t>(sizeof(uintptr_t)));
                        if (!discriminatorAddress || !memory_.Read(*discriminatorAddress, ownerDiscriminator) ||
                            ownerDiscriminator > 1)
                        {
                            report.evidenceComplete = false;
                            report.failures.push_back("FProperty tuple owner discriminator was unreadable: owner=" +
                                                      ownerName + " property=" + field.name);
                            return false;
                        }
                    }
                    PropertySample sample;
                    sample.owner = owner;
                    sample.address = field.address;
                    sample.chainHead = *first;
                    sample.fieldClassAddress = field.classAddress;
                    sample.nextAddress = field.nextAddress;
                    sample.encodedOwner = encodedOwner;
                    sample.ownerDiscriminator = ownerDiscriminator;
                    sample.ownerIndex = *ownerIndex;
                    sample.ownerSize = *ownerSize;
                    sample.ownerName = ownerName;
                    sample.name = field.name;
                    sample.className = field.normalizedClassName;
                    sample.nameBytes = std::move(nameBytes);
                    sample.ownerIsUObject = field.ownerIsUObject;
                    sample.expectedArrayDim = 1;
                    sample.expectedElementSize = expectedElementSize;
                    sample.expectedOffsetInternal = expectedOffset;
                    sample.requiredFlags = expected->requiredFlags;
                    ownerProperties.push_back(std::move(sample));
                }
                const bool complete = ownerProperties.size() == expectedCount && namesSeen.size() == expectedCount;
                report.evidence.push_back("FProperty tuple owner sample: owner=" + ownerName +
                                          " size=" + std::to_string(*ownerSize) +
                                          " fields=" + std::to_string(ownerProperties.size()) + "/" +
                                          std::to_string(expectedCount) + " chain_fields=" +
                                          std::to_string(chain.fields.size()) + " complete=" + std::to_string(complete));
                if (!complete)
                    return true;
                sampledOwners.insert(owner);
                sampledAnchorOwners.insert(owner);
                for (PropertySample &property : ownerProperties)
                {
                    sampledClasses.insert(property.className);
                    properties.push_back(std::move(property));
                }
                return true;
            };

            if (!collectOwner(*guid, names_.guidStruct, 4,
                              [&](const std::string &name, const std::string &className, int32_t)
                                  -> std::optional<ExpectedPropertyField>
                              {
                                  int32_t offset = -1;
                                  if (name == "A")
                                      offset = 0;
                                  else if (name == "B")
                                      offset = 4;
                                  else if (name == "C")
                                      offset = 8;
                                  else if (name == "D")
                                      offset = 12;
                                  if (offset < 0 || !classIs(className, {"IntProperty", "Int32Property", "UInt32Property"}))
                                      return std::nullopt;
                                  return coreFlags(offset, 4);
                              }))
                return false;

            const auto color = FindObjectByName(schema, names_.colorStruct);
            if (!color)
                report.evidence.push_back("FProperty tuple owner sample unavailable: owner=" + names_.colorStruct);
            else if (*color != *guid &&
                     !collectOwner(*color, names_.colorStruct, 4,
                                   [&](const std::string &name, const std::string &className, int32_t)
                                       -> std::optional<ExpectedPropertyField>
                                   {
                                       int32_t offset = -1;
                                       if (name == "B")
                                           offset = 0;
                                       else if (name == "G")
                                           offset = 1;
                                       else if (name == "R")
                                           offset = 2;
                                       else if (name == "A")
                                           offset = 3;
                                       if (offset < 0 || !classIs(className, {"ByteProperty", "Int8Property"}))
                                           return std::nullopt;
                                       return coreFlags(offset, 1);
                                   }))
                return false;

            const auto vector = FindObjectByName(schema, names_.vectorStruct);
            if (!vector)
                report.evidence.push_back("FProperty tuple owner sample unavailable: owner=" + names_.vectorStruct);
            else if (!sampledOwners.contains(*vector))
            {
                const auto vectorSize = model.StructSize(*vector);
                const int32_t componentSize = vectorSize && *vectorSize > 0 && *vectorSize % 3 == 0
                                                  ? *vectorSize / 3
                                                  : -1;
                if (componentSize == 4 || componentSize == 8)
                {
                    if (!collectOwner(*vector, names_.vectorStruct, 3,
                                      [&](const std::string &name, const std::string &className,
                                          int32_t) -> std::optional<ExpectedPropertyField>
                                      {
                                          int32_t component = -1;
                                          if (name == "X")
                                              component = 0;
                                          else if (name == "Y")
                                              component = 1;
                                          else if (name == "Z")
                                              component = 2;
                                          const bool classMatches = componentSize == 4
                                                                        ? className == "FloatProperty"
                                                                        : className == "DoubleProperty";
                                          if (component < 0 || !classMatches)
                                              return std::nullopt;
                                          return coreFlags(component * componentSize, componentSize);
                                      }))
                        return false;
                }
                else
                {
                    report.evidence.push_back("FProperty tuple owner sample: owner=" + names_.vectorStruct +
                                              " size=" + (vectorSize ? std::to_string(*vectorSize) : "unreadable") +
                                              " fields=0/3 complete=0 reason=unsupported-vector-size");
                }
            }

            const auto collectGenericOwner = [&](uintptr_t owner, const std::string &ownerName) -> bool
            {
                if (sampledOwners.contains(owner) || properties.size() >= 32)
                    return true;
                const auto ownerSize = model.StructSize(owner);
                const auto first = model.StructProperties(owner);
                const auto ownerIndex = model.InternalIndex(owner);
                if (!ownerSize || *ownerSize <= 0 || !first || *first == 0 || !ownerIndex || *ownerIndex < 0)
                    return true;
                const size_t fieldsRemaining = kMaxGenericChainFields - genericFieldNodesScanned;
                if (fieldsRemaining == 0)
                    return true;
                const size_t fieldLimit = std::min(kMaxGenericFieldsPerOwner, fieldsRemaining);
                const FieldChainResult chain = model.FieldsWithStatus(*first, fieldLimit);
                genericFieldNodesScanned += chain.fields.size();
                const bool chainTruncated = chain.status == FieldChainStatus::LimitExceeded;
                if (!chain.Complete() && !chainTruncated)
                {
                    ++incompleteGenericChains;
                    report.searchComplete = false;
                    report.evidenceComplete = false;
                    report.evidence.push_back("FProperty tuple owner skipped: owner=" + ownerName +
                                              " reason=incomplete-chain state=" +
                                              std::to_string(static_cast<int>(chain.status)));
                    report.failures.push_back("FProperty tuple owner chain is incomplete: owner=" + ownerName);
                    return false;
                }
                if (chainTruncated)
                {
                    ++incompleteGenericChains;
                    report.searchComplete = false;
                    report.evidenceComplete = false;
                    report.failures.push_back("FProperty tuple owner chain exceeded its sample limit: owner=" +
                                              ownerName + " fields=" +
                                              std::to_string(chain.fields.size()));
                    return false;
                }
                std::unordered_set<std::string> ownerTypes;
                size_t added = 0;
                for (const FieldMetadata &field : chain.fields)
                {
                    if (!IsPropertyFieldKind(field.kind) || !field.ownerIsUObject || field.ownerAddress != owner)
                        continue;
                    const auto elementSize = primitiveElementSize(field.normalizedClassName);
                    if (!elementSize || !ownerTypes.insert(field.normalizedClassName).second)
                        continue;
                    const auto nameAddress = Add(field.address, schema.ffield.name);
                    const auto ownerAddress = Add(field.address, schema.ffield.owner);
                    std::vector<uint8_t> nameBytes(static_cast<size_t>(schema.fname.size));
                    uintptr_t encodedOwner = 0;
                    if (!nameAddress || nameBytes.empty() || !ownerAddress ||
                        !memory_.ReadBytes(*nameAddress, nameBytes.data(), nameBytes.size()).Ok() ||
                        !memory_.Read(*ownerAddress, encodedOwner))
                    {
                        report.evidenceComplete = false;
                        report.failures.push_back("FProperty tuple owner sample identity was unreadable: owner=" +
                                                  ownerName + " property=" + field.name);
                        return false;
                    }
                    uint8_t ownerDiscriminator = 0;
                    if (schema.features.fFieldOwnerEncoding == FFieldOwnerEncoding::ExplicitBoolean)
                    {
                        const auto discriminatorAddress = Add(*ownerAddress, static_cast<int32_t>(sizeof(uintptr_t)));
                        if (!discriminatorAddress || !memory_.Read(*discriminatorAddress, ownerDiscriminator) ||
                            ownerDiscriminator > 1)
                        {
                            report.evidenceComplete = false;
                            report.failures.push_back("FProperty tuple owner discriminator was unreadable: owner=" +
                                                      ownerName + " property=" + field.name);
                            return false;
                        }
                    }
                    PropertySample sample;
                    sample.owner = owner;
                    sample.address = field.address;
                    sample.chainHead = *first;
                    sample.fieldClassAddress = field.classAddress;
                    sample.nextAddress = field.nextAddress;
                    sample.encodedOwner = encodedOwner;
                    sample.ownerDiscriminator = ownerDiscriminator;
                    sample.ownerIndex = *ownerIndex;
                    sample.ownerSize = *ownerSize;
                    sample.ownerName = ownerName;
                    sample.name = field.name;
                    sample.className = field.normalizedClassName;
                    sample.nameBytes = std::move(nameBytes);
                    sample.ownerIsUObject = field.ownerIsUObject;
                    sample.expectedElementSize = *elementSize;
                    properties.push_back(std::move(sample));
                    sampledClasses.insert(field.normalizedClassName);
                    sampledGenericClasses.insert(field.normalizedClassName);
                    ++added;
                    if (added >= 4 || properties.size() >= 32)
                        break;
                }
                if (added != 0)
                {
                    sampledOwners.insert(owner);
                    sampledGenericOwners.insert(owner);
                    genericSampleCount += added;
                }
                report.evidence.push_back("FProperty tuple owner sample: owner=" + ownerName +
                                          " size=" + std::to_string(*ownerSize) +
                                          " fields=" + std::to_string(added) +
                                          " chain_fields=" + std::to_string(chain.fields.size()) +
                                          " chain_truncated=" + std::to_string(chainTruncated));
                return true;
            };

            if (!session_.bootstrap || !session_.bootstrap->IsValid() || session_.bootstrap->readFailed)
            {
                report.evidenceComplete = false;
                report.failures.push_back("FProperty tuple owner bootstrap samples are incomplete");
                return false;
            }
            const auto &objects = session_.Objects(schema);
            if (session_.indexLimited || session_.indexReadFailed)
            {
                report.sampleTruncated = session_.indexLimited;
                report.searchComplete = false;
                report.evidenceComplete = false;
                report.failures.push_back("FProperty tuple owner index is incomplete");
                return false;
            }
            std::unordered_map<uintptr_t, std::optional<DefinitionKind>> definitionKinds;
            size_t definitionCandidates = 0;
            size_t objectSamplesVisited = 0;
            bool genericDiscoveryLimited = false;
            for (const SchemaProbeSession::ObjectSample &object : objects)
            {
                if (sampledGenericOwners.size() >= 2 && genericSampleCount >= 4)
                    break;
                if (++objectSamplesVisited > kMaxGenericObjectSamples)
                {
                    genericDiscoveryLimited = true;
                    break;
                }
                if (sampledOwners.size() >= 8 || properties.size() >= 32 ||
                    definitionCandidates >= kMaxGenericOwnerCandidates ||
                    genericFieldNodesScanned >= kMaxGenericChainFields)
                {
                    genericDiscoveryLimited = true;
                    break;
                }
                if ((object.flags & (kRFClassDefaultObject | kRFUnavailableDefinition)) != 0 ||
                    sampledOwners.contains(object.address) ||
                    (object.className != "Class" && object.className != "ScriptStruct" &&
                     object.className.find("Class") == std::string::npos &&
                     object.className.find("Struct") == std::string::npos))
                    continue;
                auto kind = definitionKinds.find(object.classAddress);
                if (kind == definitionKinds.end())
                    kind = definitionKinds.emplace(object.classAddress,
                                                   model.DefinitionKindForClass(object.classAddress))
                               .first;
                if (!kind->second || (*kind->second != DefinitionKind::Class &&
                                      *kind->second != DefinitionKind::Struct))
                    continue;
                ++definitionCandidates;
                if (!collectGenericOwner(object.address, object.name.empty() ? "<empty>" : object.name))
                    return false;
            }
            if (genericDiscoveryLimited)
            {
                report.budgetExhausted = true;
                report.searchComplete = false;
                report.evidenceComplete = false;
                report.failures.push_back("FProperty tuple owner discovery reached its bounded scan limit");
                return false;
            }
            report.evidence.push_back("FProperty tuple owner discovery: definition_candidates=" +
                                      std::to_string(definitionCandidates) +
                                      " owners=" + std::to_string(sampledOwners.size()) +
                                      " anchor_owners=" + std::to_string(sampledAnchorOwners.size()) +
                                      " generic_owners=" + std::to_string(sampledGenericOwners.size()) +
                                      " generic_classes=" + std::to_string(sampledGenericClasses.size()) +
                                      " generic_samples=" + std::to_string(genericSampleCount) +
                                      " generic_field_nodes=" + std::to_string(genericFieldNodesScanned) +
                                      " incomplete_generic_chains=" + std::to_string(incompleteGenericChains) +
                                      " properties=" + std::to_string(properties.size()));

            if (properties.size() < 8 || sampledOwners.size() < 3 || sampledGenericOwners.size() < 2 ||
                sampledGenericClasses.size() < 2 || genericSampleCount < 4 || sampledClasses.size() < 2)
            {
                report.evidence.push_back("FProperty tuple sample coverage: owners=" +
                                          std::to_string(sampledOwners.size()) +
                                          " anchor_owners=" + std::to_string(sampledAnchorOwners.size()) +
                                          " generic_owners=" + std::to_string(sampledGenericOwners.size()) +
                                          " property_classes=" + std::to_string(sampledClasses.size()) +
                                          " generic_classes=" + std::to_string(sampledGenericClasses.size()) +
                                          " generic_samples=" + std::to_string(genericSampleCount) +
                                          " samples=" + std::to_string(properties.size()));
                report.failures.push_back("FProperty core tuple requires multiple independent owners and property classes");
                return false;
            }

            const int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
            const int32_t fieldTail = schema.ffield.name + schema.fname.size + static_cast<int32_t>(sizeof(uint32_t));
            const int32_t propertyStart = ((fieldTail + pointerSize - 1) / pointerSize) * pointerSize;
            const int32_t candidateStart = std::max<int32_t>(0, propertyStart - pointerSize);
            constexpr size_t kMaxTupleMemberReads = 65536;
            constexpr size_t kMaxTupleCombinationChecks = 65536;
            size_t tupleMemberReads = 0;
            bool tupleReadBudgetExhausted = false;
            bool tupleReadFailed = false;
            const auto readTupleMember = [&](uintptr_t base, int32_t offset, auto &value)
            {
                const auto address = Add(base, offset);
                if (!address || !memory_.IsReadable(*address, sizeof(value)))
                    return false;
                if (tupleMemberReads >= kMaxTupleMemberReads)
                {
                    tupleReadBudgetExhausted = true;
                    return false;
                }
                ++tupleMemberReads;
                if (!memory_.Read(*address, value))
                {
                    tupleReadFailed = true;
                    return false;
                }
                return true;
            };
            struct HeaderValues
            {
                int32_t arrayDim = 0;
                int32_t elementSize = 0;
                uint64_t extent = 0;
            };
            struct HeaderCandidate
            {
                int32_t arrayDimOffset = -1;
                int32_t elementSizeOffset = -1;
                bool sourceLayout = false;
                std::vector<HeaderValues> values;
            };
            std::vector<HeaderCandidate> headerCandidates;
            for (int32_t arrayDimOffset = candidateStart;
                 arrayDimOffset <= 0xA0 - static_cast<int32_t>(sizeof(int32_t) * 2); arrayDimOffset += 4)
            {
                HeaderCandidate candidate;
                candidate.arrayDimOffset = arrayDimOffset;
                candidate.elementSizeOffset = arrayDimOffset + static_cast<int32_t>(sizeof(int32_t));
                candidate.sourceLayout = arrayDimOffset == propertyStart;
                candidate.values.reserve(properties.size());
                bool valid = true;
                for (const PropertySample &property : properties)
                {
                    int32_t arrayDim = 0;
                    int32_t elementSize = 0;
                    if (!readTupleMember(property.address, candidate.arrayDimOffset, arrayDim) ||
                        !readTupleMember(property.address, candidate.elementSizeOffset, elementSize) ||
                        arrayDim <= 0 || arrayDim > 65536 || elementSize <= 0 || elementSize > 0x10000000 ||
                        property.ownerSize <= 0 ||
                        (property.expectedArrayDim >= 0 && arrayDim != property.expectedArrayDim) ||
                        (property.expectedElementSize >= 0 && elementSize != property.expectedElementSize))
                    {
                        valid = false;
                        break;
                    }
                    const uint64_t extent = static_cast<uint64_t>(arrayDim) * static_cast<uint64_t>(elementSize);
                    if (extent == 0 || extent > static_cast<uint64_t>(property.ownerSize))
                    {
                        valid = false;
                        break;
                    }
                    candidate.values.push_back({arrayDim, elementSize, extent});
                }
                if (tupleReadBudgetExhausted || tupleReadFailed)
                    break;
                if (valid)
                    headerCandidates.push_back(std::move(candidate));
            }
            if (tupleReadBudgetExhausted || tupleReadFailed)
            {
                report.searchComplete = false;
                report.evidenceComplete = false;
                report.budgetExhausted = tupleReadBudgetExhausted;
                report.failures.push_back(tupleReadBudgetExhausted
                                              ? "FProperty tuple probe reached its bounded member-read limit"
                                              : "FProperty tuple probe required member data was unreadable");
                return false;
            }

            struct PropertyTupleCandidate
            {
                int32_t arrayDim = -1;
                int32_t elementSize = -1;
                int32_t propertyFlags = -1;
                int32_t offsetInternal = -1;
                bool sourceLayout = false;
                bool sourceFlagsLayout = false;
                std::vector<HeaderValues> headerValues;
                std::vector<uint64_t> flagValues;
                std::vector<int32_t> offsetValues;
            };
            std::vector<PropertyTupleCandidate> diagnosticCandidates;
            size_t tupleCombinationChecks = 0;
            size_t completeCandidateCount = 0;
            for (const HeaderCandidate &header : headerCandidates)
            {
                if (completeCandidateCount >= 2)
                    break;
                const int32_t flagsStart = header.elementSizeOffset + static_cast<int32_t>(sizeof(int32_t));
                const int32_t sourceFlagsOffset = (flagsStart + static_cast<int32_t>(alignof(uint64_t)) - 1) /
                                                  static_cast<int32_t>(alignof(uint64_t)) *
                                                  static_cast<int32_t>(alignof(uint64_t));
                for (int32_t flagsOffset = flagsStart;
                     flagsOffset <= 0x100 - static_cast<int32_t>(sizeof(uint64_t)) && completeCandidateCount < 2;
                     flagsOffset += 4)
                {
                    std::vector<uint64_t> flagValues;
                    flagValues.reserve(properties.size());
                    bool flagsValid = true;
                    for (const PropertySample &property : properties)
                    {
                        uint64_t flags = 0;
                        if (!readTupleMember(property.address, flagsOffset, flags) || flags == 0 ||
                            (flags & 0xFFFFFFFFull) == 0xCDCDCDCDull ||
                            (flags & property.requiredFlags) != property.requiredFlags)
                        {
                            flagsValid = false;
                            break;
                        }
                        flagValues.push_back(flags);
                    }
                    if (tupleReadBudgetExhausted || tupleReadFailed)
                    {
                        report.searchComplete = false;
                        report.evidenceComplete = false;
                        report.budgetExhausted = tupleReadBudgetExhausted;
                        report.failures.push_back(tupleReadBudgetExhausted
                                                      ? "FProperty tuple probe reached its bounded member-read limit"
                                                      : "FProperty tuple probe required member data was unreadable");
                        return false;
                    }
                    if (!flagsValid)
                        continue;

                    for (int32_t offset = flagsOffset + static_cast<int32_t>(sizeof(uint64_t));
                         offset <= 0x120 - static_cast<int32_t>(sizeof(int32_t)) && completeCandidateCount < 2;
                         offset += 4)
                    {
                        if (++tupleCombinationChecks > kMaxTupleCombinationChecks)
                        {
                            report.budgetExhausted = true;
                            report.searchComplete = false;
                            report.evidenceComplete = false;
                            report.failures.push_back("FProperty tuple search reached its bounded combination limit");
                            return false;
                        }
                        std::vector<int32_t> offsetValues;
                        offsetValues.reserve(properties.size());
                        bool offsetsValid = true;
                        for (size_t sample = 0; sample < properties.size(); ++sample)
                        {
                            const PropertySample &property = properties[sample];
                            int32_t propertyOffset = -1;
                            if (!readTupleMember(property.address, offset, propertyOffset) || propertyOffset < 0 ||
                                (property.expectedOffsetInternal >= 0 &&
                                 propertyOffset != property.expectedOffsetInternal) ||
                                header.values[sample].extent > static_cast<uint64_t>(property.ownerSize) ||
                                static_cast<uint64_t>(propertyOffset) >
                                    static_cast<uint64_t>(property.ownerSize) - header.values[sample].extent)
                            {
                                offsetsValid = false;
                                break;
                            }
                            offsetValues.push_back(propertyOffset);
                        }
                        if (tupleReadBudgetExhausted || tupleReadFailed)
                        {
                            report.searchComplete = false;
                            report.evidenceComplete = false;
                            report.budgetExhausted = tupleReadBudgetExhausted;
                            report.failures.push_back(tupleReadBudgetExhausted
                                                          ? "FProperty tuple probe reached its bounded member-read limit"
                                                          : "FProperty tuple probe required member data was unreadable");
                            return false;
                        }
                        if (!offsetsValid)
                            continue;
                        for (size_t left = 0; offsetsValid && left < properties.size(); ++left)
                        {
                            if (properties[left].className == "BoolProperty")
                                continue;
                            const uint64_t leftStart = static_cast<uint64_t>(offsetValues[left]);
                            const uint64_t leftEnd = leftStart + header.values[left].extent;
                            for (size_t right = left + 1; right < properties.size(); ++right)
                            {
                                if (properties[left].owner != properties[right].owner ||
                                    properties[right].className == "BoolProperty")
                                    continue;
                                const uint64_t rightStart = static_cast<uint64_t>(offsetValues[right]);
                                const uint64_t rightEnd = rightStart + header.values[right].extent;
                                if (leftStart < rightEnd && rightStart < leftEnd)
                                {
                                    offsetsValid = false;
                                    break;
                                }
                            }
                        }
                        if (!offsetsValid)
                            continue;
                        ++completeCandidateCount;
                        if (diagnosticCandidates.size() < 2)
                            diagnosticCandidates.push_back({header.arrayDimOffset, header.elementSizeOffset,
                                                            flagsOffset, offset, header.sourceLayout,
                                                            flagsOffset == sourceFlagsOffset, header.values,
                                                            flagValues, std::move(offsetValues)});
                    }
                }
            }

            std::string sampleSummary;
            for (const PropertySample &property : properties)
            {
                if (!sampleSummary.empty())
                    sampleSummary += ",";
                sampleSummary += property.ownerName + "." + property.name + ":" + property.className +
                                 "(size=" + std::to_string(property.ownerSize) + ")";
            }
            report.evidence.push_back("FProperty tuple samples: owners=" + std::to_string(sampledOwners.size()) +
                                      " property_classes=" + std::to_string(sampledClasses.size()) +
                                      " count=" + std::to_string(properties.size()) + " values=" + sampleSummary);
            report.evidence.push_back("FProperty tuple search: header_candidates=" +
                                      std::to_string(headerCandidates.size()) +
                                      " member_reads=" + std::to_string(tupleMemberReads) +
                                      " combination_checks=" + std::to_string(tupleCombinationChecks) +
                                      " complete_candidates=" + std::to_string(completeCandidateCount) +
                                      " candidate_count_capped=" + std::to_string(completeCandidateCount >= 2) +
                                      " detailed_candidates_shown=" + std::to_string(diagnosticCandidates.size()));

            for (size_t index = 0; index < diagnosticCandidates.size(); ++index)
            {
                const PropertyTupleCandidate &candidate = diagnosticCandidates[index];
                std::string observations;
                for (size_t sample = 0; sample < properties.size(); ++sample)
                {
                    const PropertySample &property = properties[sample];
                    if (!observations.empty())
                        observations += ",";
                    observations += property.ownerName + "." + property.name + ":" +
                                    std::to_string(candidate.headerValues[sample].arrayDim) + "/" +
                                    std::to_string(candidate.headerValues[sample].elementSize) + "/" +
                                    std::to_string(candidate.flagValues[sample]) + "/" +
                                    std::to_string(candidate.offsetValues[sample]);
                }
                report.evidence.push_back("FProperty tuple candidate: index=" + std::to_string(index) +
                                          " array_dim_offset=" + std::to_string(candidate.arrayDim) +
                                          " element_size_offset=" + std::to_string(candidate.elementSize) +
                                          " property_flags_offset=" + std::to_string(candidate.propertyFlags) +
                                          " offset_internal_offset=" + std::to_string(candidate.offsetInternal) +
                                          " source_layout=" + std::to_string(candidate.sourceLayout) +
                                          " source_flags_layout=" + std::to_string(candidate.sourceFlagsLayout) +
                                          " observation_count=" + std::to_string(properties.size()) +
                                          " observations=" + observations);
            }
            if (completeCandidateCount == 0)
            {
                report.failures.push_back("FProperty core layout tuple candidates were rejected; header_candidates=" +
                                          std::to_string(headerCandidates.size()));
                return false;
            }
            if (completeCandidateCount >= 2)
            {
                report.ambiguous = true;
                report.failures.push_back("FProperty core layout has multiple non-equivalent physical tuples; candidates_at_least=" +
                                          std::to_string(completeCandidateCount));
                return false;
            }

            PropertyTupleCandidate selected = diagnosticCandidates.front();
            const auto revalidationFailure = [&](const std::string &reason)
            {
                report.evidenceComplete = false;
                report.searchComplete = false;
                report.failures.push_back("FProperty tuple final fresh revalidation failed: " + reason);
                return false;
            };
            for (size_t sample = 0; sample < properties.size(); ++sample)
            {
                const PropertySample &property = properties[sample];
                const auto freshRead = [&](uintptr_t base, int32_t offset, auto &value)
                {
                    const auto address = Add(base, offset);
                    return address && memory_.ReadFreshBytes(*address, &value, sizeof(value)).Ok();
                };
                int32_t ownerIndex = -1;
                int32_t ownerSize = -1;
                uintptr_t chainHead = 0;
                uintptr_t fieldClass = 0;
                uintptr_t next = 0;
                uintptr_t encodedOwner = 0;
                if (!freshRead(property.owner, schema.uobject.internalIndex, ownerIndex) ||
                    ownerIndex != property.ownerIndex)
                    return revalidationFailure("owner-index-changed owner=" + property.ownerName);
                if (!freshRead(property.owner, schema.ustruct.propertiesSizeOffset, ownerSize) ||
                    ownerSize != property.ownerSize)
                    return revalidationFailure("owner-size-changed owner=" + property.ownerName);
                if (!freshRead(property.owner, schema.ustruct.childProperties, chainHead) ||
                    chainHead != property.chainHead)
                    return revalidationFailure("owner-chain-head-changed owner=" + property.ownerName);
                if (!freshRead(property.address, schema.ffield.classPointer, fieldClass) ||
                    fieldClass != property.fieldClassAddress)
                    return revalidationFailure("field-class-changed owner=" + property.ownerName +
                                               " property=" + property.name);
                if (!freshRead(property.address, schema.ffield.next, next) || next != property.nextAddress)
                    return revalidationFailure("field-next-changed owner=" + property.ownerName +
                                               " property=" + property.name);
                if (!freshRead(property.address, schema.ffield.owner, encodedOwner) ||
                    encodedOwner != property.encodedOwner)
                    return revalidationFailure("field-owner-changed owner=" + property.ownerName +
                                               " property=" + property.name);
                if (schema.features.fFieldOwnerEncoding == FFieldOwnerEncoding::TaggedPointer &&
                    ((encodedOwner & uintptr_t{1}) == 0 ||
                     (encodedOwner & ~uintptr_t{1}) != property.owner))
                    return revalidationFailure("field-owner-kind-changed owner=" + property.ownerName +
                                               " property=" + property.name);
                if (schema.features.fFieldOwnerEncoding == FFieldOwnerEncoding::ExplicitBoolean &&
                    encodedOwner != property.owner)
                    return revalidationFailure("field-owner-address-changed owner=" + property.ownerName +
                                               " property=" + property.name);
                if (schema.features.fFieldOwnerEncoding == FFieldOwnerEncoding::ExplicitBoolean)
                {
                    uint8_t ownerDiscriminator = 0;
                    const auto ownerAddress = Add(property.address, schema.ffield.owner);
                    const auto discriminatorAddress = ownerAddress
                                                          ? Add(*ownerAddress, static_cast<int32_t>(sizeof(uintptr_t)))
                                                          : std::nullopt;
                    if (!discriminatorAddress ||
                        !memory_.ReadFreshBytes(*discriminatorAddress, &ownerDiscriminator,
                                                sizeof(ownerDiscriminator))
                             .Ok() ||
                        ownerDiscriminator != property.ownerDiscriminator || ownerDiscriminator != 1 ||
                        !property.ownerIsUObject)
                        return revalidationFailure("field-owner-discriminator-changed owner=" + property.ownerName +
                                                   " property=" + property.name);
                }
                std::vector<uint8_t> nameBytes(property.nameBytes.size());
                const auto nameAddress = Add(property.address, schema.ffield.name);
                if (!nameAddress || nameBytes.empty() ||
                    !memory_.ReadFreshBytes(*nameAddress, nameBytes.data(), nameBytes.size()).Ok() ||
                    nameBytes != property.nameBytes)
                    return revalidationFailure("field-name-changed owner=" + property.ownerName +
                                               " property=" + property.name);

                int32_t arrayDim = -1;
                int32_t elementSize = -1;
                uint64_t flags = 0;
                int32_t offsetInternal = -1;
                if (!freshRead(property.address, selected.arrayDim, arrayDim) ||
                    arrayDim != selected.headerValues[sample].arrayDim ||
                    !freshRead(property.address, selected.elementSize, elementSize) ||
                    elementSize != selected.headerValues[sample].elementSize ||
                    !freshRead(property.address, selected.propertyFlags, flags) ||
                    flags != selected.flagValues[sample] ||
                    (flags & property.requiredFlags) != property.requiredFlags ||
                    !freshRead(property.address, selected.offsetInternal, offsetInternal) ||
                    offsetInternal != selected.offsetValues[sample])
                    return revalidationFailure("tuple-members-changed owner=" + property.ownerName +
                                               " property=" + property.name);
            }
            if (memory_.AddressSpaceGeneration() != propertyGeneration)
            {
                report.addressSpaceChanged = true;
                return revalidationFailure("address-space-generation-changed");
            }
            schema.property.arrayDim = selected.arrayDim;
            schema.property.elementSize = selected.elementSize;
            schema.property.propertyFlags = selected.propertyFlags;
            schema.property.offsetInternal = selected.offsetInternal;
            schema.property.baseSize = -1;
            schema.validation.properties = true;
            report.evidence.push_back("resolved FProperty physical tuple from independent owners and property classes; array_dim_offset=" +
                                      std::to_string(selected.arrayDim) +
                                      " element_size_offset=" + std::to_string(selected.elementSize) +
                                      " property_flags_offset=" + std::to_string(selected.propertyFlags) +
                                      " offset_internal_offset=" + std::to_string(selected.offsetInternal));
            return true;
        }

        const int32_t firstOffset = schema.ustruct.children;
        const int32_t nextOffset = schema.ufield.next;
        const int32_t nameOffset = schema.uobject.name;
        const auto firstAddress = Add(*guid, firstOffset);
        if (!firstAddress)
            return false;
        uintptr_t current = 0;
        if (!memory_.Read(*firstAddress, current) || current == 0)
            return false;

        std::vector<std::pair<uintptr_t, int32_t>> properties;
        std::unordered_set<uintptr_t> visited;
        std::array<bool, 4> seenNames{};
        size_t walked = 0;
        while (current != 0)
        {
            if (walked >= 32 || !visited.insert(current).second)
            {
                report.searchComplete = false;
                report.failures.push_back(walked >= 32 ? "Guid property chain exceeded its traversal limit"
                                                       : "Guid property chain contains a cycle");
                return false;
            }
            ++walked;
            const auto nameAddress = Add(current, nameOffset);
            if (!nameAddress)
            {
                report.evidenceComplete = false;
                report.failures.push_back("Guid property chain name address overflowed");
                return false;
            }
            int32_t rawName = 0;
            if (!memory_.Read(*nameAddress, rawName))
            {
                report.evidenceComplete = false;
                report.failures.push_back("Guid property chain name was unreadable");
                return false;
            }
            rawName = binding_.decode.nameIndex(rawName, *nameAddress);
            const auto propertyName = names.ReadName(rawName);
            if (!propertyName)
            {
                report.evidenceComplete = false;
                report.failures.push_back("Guid property chain FName could not be decoded");
                return false;
            }
            if (*propertyName == "A" || *propertyName == "B" || *propertyName == "C" || *propertyName == "D")
            {
                const size_t nameIndex = static_cast<size_t>((*propertyName)[0] - 'A');
                if (seenNames[nameIndex])
                {
                    report.ambiguous = true;
                    report.failures.push_back("Guid property chain contains a duplicate A/B/C/D property name");
                    return false;
                }
                seenNames[nameIndex] = true;
                const int32_t expectedOffset = (*propertyName == "A" ? 0 : *propertyName == "B" ? 4
                                                                       : *propertyName == "C"   ? 8
                                                                                                : 12);
                properties.emplace_back(current, expectedOffset);
            }
            const auto nextAddressValue = Add(current, nextOffset);
            uintptr_t next = 0;
            if (!nextAddressValue || !memory_.Read(*nextAddressValue, next))
            {
                report.evidenceComplete = false;
                report.failures.push_back("Guid property chain next link was unreadable");
                return false;
            }
            current = next;
        }
        if (properties.size() != 4 || !std::all_of(seenNames.begin(), seenNames.end(), [](bool value)
                                                   { return value; }))
        {
            report.failures.push_back("Guid property chain did not expose exactly one complete A/B/C/D set");
            return false;
        }

        const auto matchesUniform = [&](int32_t offset, int32_t expected)
        {
            for (const auto &[property, ignored] : properties)
            {
                (void)ignored;
                int32_t value = 0;
                const auto address = Add(property, offset);
                if (!address || !memory_.Read(*address, value) || value != expected)
                    return false;
            }
            return true;
        };

        const int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
        const int32_t fieldTail = schema.ufield.next + pointerSize;
        const int32_t propertyStart = ((fieldTail + pointerSize - 1) / pointerSize) * pointerSize;

        struct PropertyHeaderCandidate
        {
            int32_t arrayDim = -1;
            int32_t elementSize = -1;
            bool sourceLayout = false;
        };
        std::vector<PropertyHeaderCandidate> headerCandidates;
        const int32_t candidateStart = std::max<int32_t>(0, propertyStart - pointerSize);
        for (int32_t arrayDimOffset = candidateStart; arrayDimOffset <= 0xA0 - static_cast<int32_t>(sizeof(int32_t) * 2);
             arrayDimOffset += static_cast<int32_t>(sizeof(int32_t)))
        {
            const int32_t elementSizeOffset = arrayDimOffset + static_cast<int32_t>(sizeof(int32_t));
            if (!matchesUniform(arrayDimOffset, 1) || !matchesUniform(elementSizeOffset, 4))
                continue;
            headerCandidates.push_back({arrayDimOffset, elementSizeOffset, arrayDimOffset == propertyStart});
        }

        if (headerCandidates.empty())
        {
            report.failures.push_back("FProperty::ArrayDim/ElementSize candidates were rejected; source_offset=" +
                                      std::to_string(propertyStart) + " scan_start=" +
                                      std::to_string(candidateStart) + " candidates=0");
            return false;
        }

        struct PropertyTailCandidate
        {
            PropertyHeaderCandidate header;
            int32_t propertyFlags = -1;
            int32_t offsetInternal = -1;
            size_t exactOffsetHits = 0;
            size_t plausibleOffsetHits = 0;
            bool sourceFlagsLayout = false;
        };
        std::vector<PropertyTailCandidate> tailCandidates;
        PropertyTailCandidate bestNearCandidate;
        bool haveNearCandidate = false;
        // EPropertyFlags 位于 ArrayDim 和 ElementSize 之后，类型为 uint64_t
        // 构建配置或字段扩展可能在 flags 与 Offset_Internal 之间插入成员
        // 遍历完整的有界尾部候选，而不是把 Offset_Internal 固定在某一个 delta 上
        for (const PropertyHeaderCandidate &header : headerCandidates)
        {
            const int32_t flagsAlignment = static_cast<int32_t>(alignof(uint64_t));
            const int32_t flagsStart = header.elementSize + static_cast<int32_t>(sizeof(int32_t));
            const int32_t sourceFlagsOffset = (flagsStart + flagsAlignment - 1) / flagsAlignment * flagsAlignment;
            for (int32_t flagsOffset = header.elementSize + static_cast<int32_t>(sizeof(int32_t));
                 flagsOffset <= 0x100 - static_cast<int32_t>(sizeof(uint64_t)); flagsOffset += 4)
            {
                bool flagsValid = true;
                for (const auto &[property, ignored] : properties)
                {
                    (void)ignored;
                    uint64_t flags = 0;
                    const auto address = Add(property, flagsOffset);
                    if (!address || !memory_.Read(*address, flags) || flags == 0 ||
                        (flags & 0xE000000000000000ull) != 0 ||
                        (flags & 0xFFFFFFFFull) == 0xCDCDCDCDull)
                    {
                        flagsValid = false;
                        break;
                    }
                }
                if (!flagsValid)
                    continue;

                for (int32_t offset = flagsOffset + static_cast<int32_t>(sizeof(uint64_t));
                     offset <= 0x120 - static_cast<int32_t>(sizeof(int32_t)); offset += 4)
                {
                    size_t exactOffsetHits = 0;
                    size_t plausibleOffsetHits = 0;
                    for (const auto &[property, expected] : properties)
                    {
                        int32_t value = 0;
                        const auto address = Add(property, offset);
                        if (!address || !memory_.Read(*address, value))
                            continue;
                        if (value == expected)
                            ++exactOffsetHits;
                        if (value >= 0 && value <= 0x10000)
                            ++plausibleOffsetHits;
                    }
                    PropertyTailCandidate candidate{header, flagsOffset, offset, exactOffsetHits,
                                                    plausibleOffsetHits, flagsOffset == sourceFlagsOffset};
                    if (exactOffsetHits == properties.size())
                        tailCandidates.push_back(candidate);
                    if (!haveNearCandidate ||
                        exactOffsetHits > bestNearCandidate.exactOffsetHits ||
                        (exactOffsetHits == bestNearCandidate.exactOffsetHits &&
                         plausibleOffsetHits > bestNearCandidate.plausibleOffsetHits))
                    {
                        bestNearCandidate = candidate;
                        haveNearCandidate = true;
                    }
                }
            }
        }

        std::sort(tailCandidates.begin(), tailCandidates.end(),
                  [](const PropertyTailCandidate &left, const PropertyTailCandidate &right)
                  {
                      if (left.header.sourceLayout != right.header.sourceLayout)
                          return left.header.sourceLayout;
                      if (left.sourceFlagsLayout != right.sourceFlagsLayout)
                          return left.sourceFlagsLayout;
                      if (left.exactOffsetHits != right.exactOffsetHits)
                          return left.exactOffsetHits > right.exactOffsetHits;
                      return left.propertyFlags < right.propertyFlags;
                  });
        if (tailCandidates.empty())
        {
            std::string nearSummary = " none";
            if (haveNearCandidate)
                nearSummary = " header_array_dim=" + std::to_string(bestNearCandidate.header.arrayDim) +
                              " header_element_size=" + std::to_string(bestNearCandidate.header.elementSize) +
                              " flags=" + std::to_string(bestNearCandidate.propertyFlags) +
                              " offset=" + std::to_string(bestNearCandidate.offsetInternal) +
                              " exact_hits=" + std::to_string(bestNearCandidate.exactOffsetHits) +
                              " plausible_hits=" + std::to_string(bestNearCandidate.plausibleOffsetHits);
            report.failures.push_back("FProperty::Offset_Internal was not resolved after PropertyFlags; headers=" +
                                      std::to_string(headerCandidates.size()) + " tail_candidates=0 near=" +
                                      nearSummary);
            return false;
        }
        // 相同源码布局优先级下，等价语义证据无法唯一确定偏移
        if (tailCandidates.size() > 1 &&
            tailCandidates[0].header.sourceLayout == tailCandidates[1].header.sourceLayout &&
            tailCandidates[0].sourceFlagsLayout == tailCandidates[1].sourceFlagsLayout)
        {
            report.ambiguous = true;
            report.failures.push_back("property layout candidates are ambiguous; candidates=" +
                                      std::to_string(tailCandidates.size()) + " first_flags=" +
                                      std::to_string(tailCandidates[0].propertyFlags) + " first_offset=" +
                                      std::to_string(tailCandidates[0].offsetInternal) + " second_flags=" +
                                      std::to_string(tailCandidates[1].propertyFlags) + " second_offset=" +
                                      std::to_string(tailCandidates[1].offsetInternal));
            return false;
        }
        const PropertyTailCandidate &selectedTail = tailCandidates.front();
        schema.property.arrayDim = selectedTail.header.arrayDim;
        schema.property.elementSize = selectedTail.header.elementSize;
        schema.property.propertyFlags = selectedTail.propertyFlags;
        schema.property.offsetInternal = selectedTail.offsetInternal;
        report.evidence.push_back("resolved UProperty layout candidate; source_offset=" +
                                  std::to_string(propertyStart) + " selected_array_dim=" +
                                  std::to_string(schema.property.arrayDim) + " selected_element_size=" +
                                  std::to_string(schema.property.elementSize) + " flags=" +
                                  std::to_string(schema.property.propertyFlags) + " offset=" +
                                  std::to_string(schema.property.offsetInternal) + " headers=" +
                                  std::to_string(headerCandidates.size()) + " source_flags_layout=" +
                                  std::to_string(selectedTail.sourceFlagsLayout) + " tail_candidates=" +
                                  std::to_string(tailCandidates.size()));

        schema.property.baseSize = -1;
        schema.validation.properties = true;
        report.evidence.push_back("resolved UProperty ArrayDim/ElementSize/Flags/Offset_Internal from Guid chain; array_dim=" +
                                  std::to_string(schema.property.arrayDim) + " element_size=" +
                                  std::to_string(schema.property.elementSize) + " flags=" +
                                  std::to_string(schema.property.propertyFlags) + " offset=" +
                                  std::to_string(schema.property.offsetInternal));
        return true;
    }

} // namespace nextdumper::ue::schema_probe
