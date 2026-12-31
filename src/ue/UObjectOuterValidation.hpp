#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "nextdumper/ue/NameStoreReader.hpp"
#include "nextdumper/ue/ObjectStoreReader.hpp"

namespace nextdumper::ue::schema_probe
{
    enum class UObjectOuterValidationState
    {
        Match,
        Contradicted,
        Unresolved,
    };

    [[nodiscard]] inline const char *UObjectOuterValidationStateName(UObjectOuterValidationState state)
    {
        switch (state)
        {
        case UObjectOuterValidationState::Match:
            return "match";
        case UObjectOuterValidationState::Contradicted:
            return "contradicted";
        case UObjectOuterValidationState::Unresolved:
            return "unresolved";
        }
        return "unresolved";
    }

    struct UObjectOuterValidationOptions
    {
        std::string_view objectClass = "Object";
        std::string_view classClass = "Class";
        std::string_view packageClass = "Package";
        size_t maxSamples = 512;
        size_t maxObjects = 4096;
        size_t maxMemoryReads = 32768;
        size_t maxStoreReads = 4096;
        size_t maxClassDepth = 32;
        size_t maxOuterDepth = 64;
    };

    struct UObjectOuterValidationResult
    {
        UObjectOuterValidationState state = UObjectOuterValidationState::Unresolved;
        uintptr_t metaClass = 0;
        uintptr_t objectClass = 0;
        uintptr_t packageClass = 0;
        size_t samples = 0;
        size_t validSamples = 0;
        size_t storedObjects = 0;
        size_t nonNullOuters = 0;
        size_t nullOuters = 0;
        size_t terminatedChains = 0;
        size_t typeWitnesses = 0;
        size_t typePackageChains = 0;
        size_t packageWitnesses = 0;
        size_t memoryReads = 0;
        size_t storeReads = 0;
        size_t readFailures = 0;
        size_t storeReadFailures = 0;
        size_t nameUnresolved = 0;
        size_t unresolved = 0;
        size_t contradictions = 0;
        size_t cycles = 0;
        size_t typeConflicts = 0;
        size_t depthLimitHits = 0;
        bool classIdentityConfirmed = false;
        bool packageClassNamed = false;
        bool packageLikeConfirmed = false;
        bool budgetExhausted = false;
        bool generationChanged = false;
        uint64_t generationBefore = 0;
        uint64_t generationAfter = 0;
        memory::ReadError firstReadError = memory::ReadError::None;
        uintptr_t firstReadAddress = 0;
        std::string firstContradiction;
        std::string firstUnresolved;
        std::string detail;
    };

    namespace uobject_outer_detail
    {
        using State = UObjectOuterValidationState;

        inline void NoteReadFailure(UObjectOuterValidationResult &result, memory::ReadError error,
                                    uintptr_t address)
        {
            ++result.readFailures;
            if (result.firstReadError == memory::ReadError::None)
            {
                result.firstReadError = error == memory::ReadError::None ? memory::ReadError::PartialRead : error;
                result.firstReadAddress = address;
            }
            if (error == memory::ReadError::AddressSpaceChanged)
                result.generationChanged = true;
            if (error == memory::ReadError::ProbeLimit || error == memory::ReadError::LimitExceeded)
                result.budgetExhausted = true;
        }

        // 名称读取也经过本候选的包装源，失败归因不依赖共享源的累计 Stats
        class CandidateMemory final : public IMemorySource
        {
        public:
            CandidateMemory(const IMemorySource &source, UObjectOuterValidationResult &result, size_t maxReads)
                : source_(source), result_(result), maxReads_(maxReads)
            {
            }

            bool IsInitialized() const override { return source_.IsInitialized(); }
            pid_t ProcessId() const override { return source_.ProcessId(); }
            uint64_t AddressSpaceGeneration() const override { return source_.AddressSpaceGeneration(); }
            bool RefreshAddressSpace() override { return false; }
            bool IsReadable(uintptr_t address, size_t size) const override { return source_.IsReadable(address, size); }
            bool IsExecutable(uintptr_t address, size_t size) const override { return source_.IsExecutable(address, size); }
            memory::ReadResult ReadBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, false);
            }
            memory::ReadResult ReadFreshBytes(uintptr_t address, void *buffer, size_t size) const override
            {
                return Read(address, buffer, size, true);
            }
            const memory::ReadStats &Stats() const override { return stats_; }
            std::span<const memory::MemoryRegion> Regions() const override { return source_.Regions(); }
            std::string ProcessName() const override { return source_.ProcessName(); }
            memory::ReadPerformance *Performance() const override { return source_.Performance(); }

        private:
            memory::ReadResult Read(uintptr_t address, void *buffer, size_t size, bool fresh) const
            {
                memory::ReadResult read;
                if (source_.AddressSpaceGeneration() != result_.generationBefore)
                    read = {memory::ReadError::AddressSpaceChanged, address, size, 0};
                else if (result_.memoryReads >= maxReads_)
                    read = {memory::ReadError::ProbeLimit, address, size, 0};
                else
                {
                    ++result_.memoryReads;
                    read = fresh ? source_.ReadFreshBytes(address, buffer, size)
                                 : source_.ReadBytes(address, buffer, size);
                }
                ++stats_.operations;
                stats_.requestedBytes += size;
                stats_.transferredBytes += read.transferred;
                if (!read.Ok())
                {
                    ++stats_.failures;
                    NoteReadFailure(result_, read.error, address);
                }
                return read;
            }

            const IMemorySource &source_;
            UObjectOuterValidationResult &result_;
            size_t maxReads_;
            mutable memory::ReadStats stats_;
        };

        struct Node
        {
            std::optional<State> identity;
            std::optional<State> checked;
            std::optional<int32_t> index;
            bool classRead = false;
            bool outerRead = false;
            bool nameRead = false;
            std::optional<uintptr_t> classObject;
            std::optional<uintptr_t> outer;
            std::optional<std::string> name;
        };

        struct Chain
        {
            State state = State::Unresolved;
            std::optional<uintptr_t> firstOuter;
            uintptr_t terminal = 0;
            uintptr_t terminalClass = 0;
        };

        class Validator
        {
        public:
            Validator(const IMemorySource &memory, const RuntimeBinding &binding, const ObjectStoreReader &objects,
                      const EngineSchema &schema, const UObjectOuterValidationOptions &options)
                : binding_(binding), objects_(objects), schema_(schema), options_(options),
                  memory_(memory, result_, options.maxMemoryReads),
                  names_(memory_, binding.nameRoot.address, binding.names, binding.decode, schema.fname, schema.features)
            {
                result_.generationBefore = memory.AddressSpaceGeneration();
            }

            UObjectOuterValidationResult Run(std::span<const std::pair<int32_t, uintptr_t>> samples)
            {
                if (!objects_.IsInitialized() || !memory_.IsInitialized())
                {
                    Unknown("object-store-or-memory-unavailable");
                    return Finish();
                }
                if (!ValidLayout())
                    return Finish();
                if (samples.empty())
                    Unknown("object-samples-unavailable");
                if (samples.size() > options_.maxSamples)
                    Limit("sample-budget-exhausted");
                const size_t count = std::min(samples.size(), options_.maxSamples);
                for (size_t i = 0; i < count; ++i)
                {
                    const auto [index, object] = samples[i];
                    ++result_.samples;
                    const State identity = Identity(object);
                    Node *node = FindNode(object);
                    if (index < 0 || (node && node->index && *node->index != index))
                        Contradiction("sample-index-identity-mismatch");
                    if (identity == State::Match && CheckObject(object) == State::Match)
                        ++result_.validSamples;
                    const Chain chain = Trace(object);
                    if (chain.firstOuter)
                    {
                        if (*chain.firstOuter == 0)
                            ++result_.nullOuters;
                        else
                            ++result_.nonNullOuters;
                    }
                }

                // Outer 节点可带来新的类型 witness，队列只含引用可达对象，不扫描整个对象表
                for (size_t i = 0; i < types_.size(); ++i)
                {
                    const uintptr_t type = types_[i];
                    const auto name = Name(type);
                    if (name && !options_.objectClass.empty() && *name == options_.objectClass)
                    {
                        if (result_.objectClass != 0 && result_.objectClass != type)
                            Unknown("object-class-name-is-ambiguous");
                        else
                            result_.objectClass = type;
                    }
                    if (name && !options_.packageClass.empty() && *name == options_.packageClass)
                    {
                        if (result_.packageClass != 0 && result_.packageClass != type)
                        {
                            packageNameAmbiguous_ = true;
                            Unknown("package-class-name-is-ambiguous");
                        }
                        else
                        {
                            result_.packageClass = type;
                            result_.packageClassNamed = true;
                        }
                    }
                    const Chain chain = Trace(type);
                    if (chain.firstOuter && *chain.firstOuter == 0)
                        TypeConflict("class-type-has-null-outer");
                }
                result_.typeWitnesses = types_.size();
                ConfirmPackage();
                ValidateTerminals();
                return Finish();
            }

        private:
            void Unknown(const char *reason)
            {
                ++result_.unresolved;
                if (result_.firstUnresolved.empty())
                    result_.firstUnresolved = reason;
            }

            State Contradiction(const char *reason)
            {
                ++result_.contradictions;
                if (result_.firstContradiction.empty())
                    result_.firstContradiction = reason;
                return State::Contradicted;
            }

            State TypeConflict(const char *reason)
            {
                ++result_.typeConflicts;
                return Contradiction(reason);
            }

            void Limit(const char *reason)
            {
                result_.budgetExhausted = true;
                Unknown(reason);
            }

            static std::optional<uintptr_t> Address(uintptr_t object, int32_t offset)
            {
                if (offset < 0 || object > std::numeric_limits<uintptr_t>::max() - static_cast<uintptr_t>(offset))
                    return std::nullopt;
                return object + static_cast<uintptr_t>(offset);
            }

            bool ValidLayout()
            {
                if (schema_.uobject.internalIndex < 0 || schema_.uobject.classPointer < 0 ||
                    schema_.uobject.name < 0 || schema_.uobject.outer < 0 ||
                    !IsValidFNameLayout(schema_.fname, schema_.features) || options_.classClass.empty())
                {
                    Unknown("candidate-uobject-or-fname-layout-unavailable");
                    return false;
                }
                const std::pair<int32_t, int32_t> spans[] = {
                    {schema_.uobject.vtable, static_cast<int32_t>(sizeof(uintptr_t))},
                    {schema_.uobject.flags, static_cast<int32_t>(sizeof(int32_t))},
                    {schema_.uobject.internalIndex, static_cast<int32_t>(sizeof(int32_t))},
                    {schema_.uobject.classPointer, static_cast<int32_t>(sizeof(uintptr_t))},
                    {schema_.uobject.name, schema_.fname.size},
                    {schema_.uobject.outer, static_cast<int32_t>(sizeof(uintptr_t))}};
                for (size_t i = 0; i < std::size(spans); ++i)
                    for (size_t j = i + 1; j < std::size(spans); ++j)
                        if (spans[i].first >= 0 && spans[j].first >= 0 &&
                            static_cast<int64_t>(spans[i].first) < static_cast<int64_t>(spans[j].first) + spans[j].second &&
                            static_cast<int64_t>(spans[j].first) < static_cast<int64_t>(spans[i].first) + spans[i].second)
                        {
                            Contradiction("candidate-uobject-fields-overlap");
                            return false;
                        }
                return true;
            }

            Node *FindNode(uintptr_t object)
            {
                const auto found = nodes_.find(object);
                if (found != nodes_.end())
                    return &found->second;
                if (nodes_.size() >= options_.maxObjects)
                {
                    Limit("object-budget-exhausted");
                    return nullptr;
                }
                return &nodes_.try_emplace(object).first->second;
            }

            template <typename T>
            bool ReadField(uintptr_t object, int32_t offset, T &value)
            {
                const auto address = Address(object, offset);
                if (!address || *address > std::numeric_limits<uintptr_t>::max() - (sizeof(T) - 1))
                {
                    Contradiction("candidate-field-address-overflow");
                    return false;
                }
                if (!memory_.ReadBytes(*address, &value, sizeof(value)).Ok())
                {
                    Unknown("candidate-field-unreadable");
                    return false;
                }
                return true;
            }

            State Identity(uintptr_t object)
            {
                if (object == 0)
                    return Contradiction("null-object-in-outer-or-class-chain");
                Node *node = FindNode(object);
                if (!node)
                    return State::Unresolved;
                if (node->identity)
                    return *node->identity;
                node->identity = State::Unresolved;
                int32_t raw = 0;
                if (!ReadField(object, schema_.uobject.internalIndex, raw))
                    return *node->identity;
                const auto address = Address(object, schema_.uobject.internalIndex);
                const int32_t index = binding_.decode.objectIndex(raw, *address);
                node->index = index;
                if (index < 0 || index >= objects_.Count())
                    return *(node->identity = Contradiction("object-index-outside-store"));
                if (result_.storeReads >= options_.maxStoreReads)
                {
                    Limit("store-read-budget-exhausted");
                    return *node->identity;
                }
                if (memory_.AddressSpaceGeneration() != result_.generationBefore)
                {
                    result_.generationChanged = true;
                    Unknown("address-space-generation-changed");
                    return *node->identity;
                }
                ++result_.storeReads;
                const ObjectReadResult stored = objects_.ReadObject(index);
                if (stored.status == ObjectReadStatus::Empty ||
                    (stored.IsValid() && stored.address != object))
                    return *(node->identity = Contradiction("object-store-identity-mismatch"));
                if (!stored.IsValid())
                {
                    ++result_.storeReadFailures;
                    NoteReadFailure(result_, stored.readError == memory::ReadError::None ? memory::ReadError::UnreadableRange : stored.readError,
                                    stored.readAddress);
                    Unknown("object-store-read-unavailable");
                    return *node->identity;
                }
                ++result_.storedObjects;
                return *(node->identity = State::Match);
            }

            std::optional<uintptr_t> Class(uintptr_t object)
            {
                Node *node = FindNode(object);
                if (!node)
                    return std::nullopt;
                if (!node->classRead)
                {
                    node->classRead = true;
                    uintptr_t raw = 0;
                    if (ReadField(object, schema_.uobject.classPointer, raw))
                        node->classObject = binding_.decode.objectClass(raw, *Address(object, schema_.uobject.classPointer));
                }
                return node->classObject;
            }

            std::optional<uintptr_t> Outer(uintptr_t object)
            {
                Node *node = FindNode(object);
                if (!node)
                    return std::nullopt;
                if (!node->outerRead)
                {
                    node->outerRead = true;
                    uintptr_t raw = 0;
                    if (ReadField(object, schema_.uobject.outer, raw))
                        node->outer = binding_.decode.objectOuter(raw, *Address(object, schema_.uobject.outer));
                }
                return node->outer;
            }

            std::optional<std::string> Name(uintptr_t object)
            {
                Node *node = FindNode(object);
                if (!node)
                    return std::nullopt;
                if (!node->nameRead)
                {
                    node->nameRead = true;
                    const auto address = Address(object, schema_.uobject.name);
                    if (address && *address <= std::numeric_limits<uintptr_t>::max() -
                                                   static_cast<uintptr_t>(schema_.fname.size - 1))
                        node->name = names_.ReadFName(*address);
                    if (!node->name || node->name->empty())
                    {
                        node->name.reset();
                        ++result_.nameUnresolved;
                        Unknown("candidate-fname-unavailable");
                    }
                }
                return node->name;
            }

            void AddType(uintptr_t object)
            {
                if (typeSet_.insert(object).second)
                    types_.push_back(object);
            }

            State ClassMeta(uintptr_t first)
            {
                std::unordered_set<uintptr_t> visited;
                uintptr_t current = first;
                for (size_t depth = 0; depth < options_.maxClassDepth; ++depth)
                {
                    const State identity = Identity(current);
                    if (identity != State::Match)
                        return identity;
                    if (!visited.insert(current).second)
                    {
                        ++result_.cycles;
                        return Contradiction("class-chain-cycle");
                    }
                    const auto next = Class(current);
                    if (!next)
                        return State::Unresolved;
                    if (*next == 0)
                        return TypeConflict("class-chain-has-null-class");
                    if (*next == current)
                    {
                        const auto name = Name(current);
                        if (!name)
                            return State::Unresolved;
                        if (*name != options_.classClass)
                            return TypeConflict("class-fixed-point-name-mismatch");
                        if (result_.metaClass != 0 && result_.metaClass != current)
                            return TypeConflict("class-fixed-points-disagree");
                        result_.metaClass = current;
                        result_.classIdentityConfirmed = true;
                        for (const uintptr_t type : visited)
                        {
                            const auto direct = Class(type);
                            if (direct && *direct == current)
                                AddType(type);
                        }
                        return State::Match;
                    }
                    if (visited.contains(*next))
                    {
                        ++result_.cycles;
                        return Contradiction("class-chain-cycle");
                    }
                    current = *next;
                }
                ++result_.depthLimitHits;
                Unknown("class-chain-depth-limit");
                return State::Unresolved;
            }

            State CheckObject(uintptr_t object)
            {
                const State identity = Identity(object);
                if (identity != State::Match)
                    return identity;
                Node *node = FindNode(object);
                if (node->checked)
                    return *node->checked;
                node->checked = State::Unresolved;
                const auto direct = Class(object);
                if (!direct)
                    return *node->checked;
                const State state = ClassMeta(*direct);
                node->checked = state;
                if (state == State::Match && *direct == result_.metaClass)
                    AddType(object);
                return state;
            }

            Chain Trace(uintptr_t start)
            {
                const auto cached = chains_.find(start);
                if (cached != chains_.end())
                    return cached->second;
                Chain chain;
                std::unordered_set<uintptr_t> visited;
                uintptr_t current = start;
                bool incomplete = false;
                for (size_t depth = 0; depth < options_.maxOuterDepth; ++depth)
                {
                    if (!visited.insert(current).second)
                    {
                        ++result_.cycles;
                        chain.state = Contradiction("outer-chain-cycle-or-self-reference");
                        return chains_.emplace(start, chain).first->second;
                    }
                    const State state = CheckObject(current);
                    if (state == State::Contradicted)
                    {
                        chain.state = state;
                        return chains_.emplace(start, chain).first->second;
                    }
                    incomplete = incomplete || state == State::Unresolved;
                    const auto next = Outer(current);
                    if (depth == 0)
                        chain.firstOuter = next;
                    if (!next)
                        return chains_.emplace(start, chain).first->second;
                    if (*next == 0)
                    {
                        chain.terminal = current;
                        const auto terminalClass = Class(current);
                        chain.terminalClass = terminalClass.value_or(0);
                        chain.state = incomplete || !terminalClass ? State::Unresolved : State::Match;
                        if (chain.state == State::Match)
                            ++result_.terminatedChains;
                        return chains_.emplace(start, chain).first->second;
                    }
                    if (visited.contains(*next))
                    {
                        ++result_.cycles;
                        chain.state = Contradiction("outer-chain-cycle-or-self-reference");
                        return chains_.emplace(start, chain).first->second;
                    }
                    current = *next;
                }
                ++result_.depthLimitHits;
                Unknown("outer-chain-depth-limit");
                return chains_.emplace(start, chain).first->second;
            }

            void ConfirmPackage()
            {
                uintptr_t consensus = 0;
                size_t completeTypes = 0;
                bool conflict = false;
                for (const uintptr_t type : types_)
                {
                    const Chain &chain = chains_.at(type);
                    if (chain.state != State::Match || !chain.firstOuter || *chain.firstOuter == 0)
                        continue;
                    ++completeTypes;
                    if (consensus == 0)
                        consensus = chain.terminalClass;
                    else if (consensus != chain.terminalClass)
                        conflict = true;
                }
                if (conflict)
                    TypeConflict("class-type-terminal-classes-disagree");
                if (consensus == result_.metaClass && consensus != 0)
                    TypeConflict("class-type-outer-terminates-in-class");
                if (result_.objectClass != 0 && consensus == result_.objectClass)
                    TypeConflict("class-type-outer-terminates-in-object");
                if (completeTypes < 2 || consensus == 0 || consensus == result_.metaClass || conflict || packageNameAmbiguous_)
                {
                    Unknown("package-type-witnesses-incomplete");
                    return;
                }
                if (result_.packageClass != 0 && result_.packageClass != consensus)
                    TypeConflict("named-package-and-type-terminal-class-disagree");

                // 已知类型身份先成立，再验证容器类自身归属于同族实例
                const auto type = nodes_.find(consensus);
                const auto own = chains_.find(consensus);
                bool closed = type != nodes_.end() && type->second.checked == State::Match &&
                              type->second.classObject == result_.metaClass && own != chains_.end() &&
                              own->second.state == State::Match && own->second.terminalClass == consensus &&
                              own->second.firstOuter && *own->second.firstOuter != 0;
                if (closed)
                {
                    const auto owner = nodes_.find(*own->second.firstOuter);
                    closed = owner != nodes_.end() && owner->second.checked == State::Match &&
                             owner->second.classObject == consensus;
                }
                if (!closed)
                {
                    Unknown("package-like-owner-class-closure-unconfirmed");
                    return;
                }
                if (result_.packageClass == 0)
                    result_.packageClass = consensus;
                result_.packageLikeConfirmed = result_.packageClass == consensus;
            }

            void ValidateTerminals()
            {
                std::unordered_set<uintptr_t> terminals;
                for (const auto &[start, chain] : chains_)
                {
                    if (chain.terminal == 0)
                        continue;
                    const auto terminal = nodes_.find(chain.terminal);
                    const bool knownTerminal = terminal != nodes_.end() && terminal->second.checked == State::Match;
                    if (knownTerminal && result_.classIdentityConfirmed && chain.terminalClass == result_.metaClass)
                        TypeConflict("outer-chain-terminal-is-class-type");
                    else if (knownTerminal && result_.objectClass != 0 && chain.terminalClass == result_.objectClass)
                        TypeConflict("outer-chain-terminal-is-object-type");
                    else if (knownTerminal && result_.packageClass != 0 && !packageNameAmbiguous_ && chain.terminalClass != 0 &&
                             chain.terminalClass != result_.packageClass)
                        TypeConflict("outer-chain-terminal-is-not-package-type");
                    if (typeSet_.contains(start) && chain.state == State::Match && result_.packageClass != 0 &&
                        chain.terminalClass == result_.packageClass)
                        ++result_.typePackageChains;
                    if (knownTerminal)
                        terminals.insert(chain.terminal);
                }
                for (const uintptr_t terminal : terminals)
                {
                    const auto name = Name(terminal);
                    if (name && *name == "None")
                        Contradiction("outer-chain-terminal-is-unnamed");
                }
                if (result_.packageClass != 0)
                    for (const auto &[object, node] : nodes_)
                        if (node.checked == State::Match && node.classObject == result_.packageClass)
                            ++result_.packageWitnesses;
            }

            UObjectOuterValidationResult Finish()
            {
                result_.generationAfter = memory_.AddressSpaceGeneration();
                result_.generationChanged = result_.generationChanged || result_.generationAfter != result_.generationBefore;
                if (result_.generationChanged)
                    result_.state = State::Unresolved;
                else if (result_.contradictions != 0)
                    result_.state = State::Contradicted;
                else if (result_.unresolved == 0 && !result_.budgetExhausted && result_.readFailures == 0 &&
                         result_.samples != 0 && result_.validSamples == result_.samples &&
                         result_.classIdentityConfirmed && result_.packageLikeConfirmed &&
                         result_.typeWitnesses >= 2 && result_.typePackageChains == result_.typeWitnesses &&
                         result_.packageWitnesses != 0)
                    result_.state = State::Match;
                result_.detail = std::string("outer_relation=") + UObjectOuterValidationStateName(result_.state) +
                                 " meta_class=" + std::to_string(result_.metaClass) +
                                 " object_class=" + std::to_string(result_.objectClass) +
                                 " package_class=" + std::to_string(result_.packageClass) +
                                 " class_identity_confirmed=" + std::to_string(result_.classIdentityConfirmed) +
                                 " package_named=" + std::to_string(result_.packageClassNamed) +
                                 " package_like_confirmed=" + std::to_string(result_.packageLikeConfirmed) +
                                 " samples=" + std::to_string(result_.samples) +
                                 " valid_samples=" + std::to_string(result_.validSamples) +
                                 " null_outers=" + std::to_string(result_.nullOuters) +
                                 " nonnull_outers=" + std::to_string(result_.nonNullOuters) +
                                 " type_witnesses=" + std::to_string(result_.typeWitnesses) +
                                 " type_package_chains=" + std::to_string(result_.typePackageChains) +
                                 " package_witnesses=" + std::to_string(result_.packageWitnesses) +
                                 " terminated_chains=" + std::to_string(result_.terminatedChains) +
                                 " contradictions=" + std::to_string(result_.contradictions) +
                                 " cycles=" + std::to_string(result_.cycles) +
                                 " type_conflicts=" + std::to_string(result_.typeConflicts) +
                                 " unresolved=" + std::to_string(result_.unresolved) +
                                 " name_unresolved=" + std::to_string(result_.nameUnresolved) +
                                 " read_failures=" + std::to_string(result_.readFailures) +
                                 " first_read_error=" + std::to_string(static_cast<int>(result_.firstReadError)) +
                                 " first_read_address=" + std::to_string(result_.firstReadAddress) +
                                 " store_read_failures=" + std::to_string(result_.storeReadFailures) +
                                 " memory_reads=" + std::to_string(result_.memoryReads) +
                                 " store_reads=" + std::to_string(result_.storeReads) +
                                 " depth_limits=" + std::to_string(result_.depthLimitHits) +
                                 " budget_exhausted=" + std::to_string(result_.budgetExhausted) +
                                 " generation_before=" + std::to_string(result_.generationBefore) +
                                 " generation_after=" + std::to_string(result_.generationAfter) +
                                 " generation_changed=" + std::to_string(result_.generationChanged);
                if (!result_.firstContradiction.empty())
                    result_.detail += " contradiction=" + result_.firstContradiction;
                if (!result_.firstUnresolved.empty())
                    result_.detail += " incomplete=" + result_.firstUnresolved;
                return std::move(result_);
            }

            const RuntimeBinding &binding_;
            const ObjectStoreReader &objects_;
            const EngineSchema &schema_;
            const UObjectOuterValidationOptions &options_;
            UObjectOuterValidationResult result_;
            CandidateMemory memory_;
            NameStoreReader names_;
            std::unordered_map<uintptr_t, Node> nodes_;
            std::unordered_map<uintptr_t, Chain> chains_;
            std::unordered_set<uintptr_t> typeSet_;
            std::vector<uintptr_t> types_;
            bool packageNameAmbiguous_ = false;
        };
    } // namespace uobject_outer_detail

    // objects 必须与 memory 使用同一读取来源
    [[nodiscard]] inline UObjectOuterValidationResult ValidateUObjectOuter(
        const IMemorySource &memory, const RuntimeBinding &binding, const ObjectStoreReader &objects,
        const EngineSchema &schema, std::span<const std::pair<int32_t, uintptr_t>> samples,
        const UObjectOuterValidationOptions &options = {})
    {
        return uobject_outer_detail::Validator(memory, binding, objects, schema, options).Run(samples);
    }
} // namespace nextdumper::ue::schema_probe
