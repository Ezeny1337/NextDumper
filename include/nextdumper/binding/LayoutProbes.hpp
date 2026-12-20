#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "nextdumper/memory/MemorySource.hpp"
#include "nextdumper/binding/RuntimeBinding.hpp"

namespace nextdumper::binding
{
    using ::nextdumper::memory::IMemorySource;

    struct LayoutProbeReport
    {
        bool accepted = false;
        double confidence = 0.0;
        int32_t tested = 0;
        int32_t valid = 0;
        int32_t empty = 0;
        std::vector<std::string> evidence;
        std::vector<std::string> failures;
        bool incomplete = false;
    };

    class ObjectLayoutProbe
    {
    public:
        explicit ObjectLayoutProbe(const IMemorySource &memory) : memory_(memory) {}

        [[nodiscard]] LayoutProbeReport Validate(uintptr_t root,
                                                 const ObjectContainerLayout &layout,
                                                 const DecodePlan &decode,
                                                 int32_t maxSamples = 200) const;

    private:
        [[nodiscard]] bool IsLikelyObject(uintptr_t address) const;

        const IMemorySource &memory_;
    };

    class NameLayoutProbe
    {
    public:
        explicit NameLayoutProbe(const IMemorySource &memory) : memory_(memory) {}

        [[nodiscard]] LayoutProbeReport Validate(uintptr_t root,
                                                 const NameContainerLayout &layout,
                                                 const DecodePlan &decode) const;

        [[nodiscard]] LayoutProbeReport Validate(uintptr_t root,
                                                 const NameContainerLayout &layout,
                                                 const DecodePlan &decode,
                                                 bool requireChunkWitness) const;

    private:
        [[nodiscard]] bool ReadString(uintptr_t address, int32_t length, bool wide,
                                      const DecodePlan &decode, std::string &out) const;
        [[nodiscard]] std::optional<std::string> ReadTerminatedString(uintptr_t address, bool wide,
                                                                      const DecodePlan &decode) const;
        [[nodiscard]] bool ReadEntry(uintptr_t entry,
                                     const NameContainerLayout &layout,
                                     const DecodePlan &decode,
                                     std::string &out) const;

        const IMemorySource &memory_;
    };
} // namespace nextdumper::binding
