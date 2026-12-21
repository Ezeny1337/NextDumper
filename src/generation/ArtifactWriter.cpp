#include "nextdumper/generation/ArtifactWriter.hpp"
#include "ArtifactMetadata.hpp"
#include "SdkEmitter.hpp"
#include "nextdumper/common/Sha256.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace nextdumper::generation
{
    namespace
    {
        struct TemporaryDirectory
        {
            std::filesystem::path path;
            bool committed = false;
            ~TemporaryDirectory()
            {
                try
                {
                    if (!committed && !path.empty())
                    {
                        std::error_code error;
                        std::filesystem::remove_all(path, error);
                        if (error)
                            std::fprintf(stderr, "Temporary artifact cleanup failed: %s\n", error.message().c_str());
                    }
                }
                catch (...)
                {
                    std::fprintf(stderr, "Temporary artifact cleanup could not complete\n");
                }
            }
        };
    } // namespace

    ArtifactWriter::ArtifactWriter(const RuntimeContext &context,
                                   const ReflectionIR &reflection,
                                   std::filesystem::path outputRoot,
                                   std::string packageName,
                                   ArtifactProvenance provenance,
                                   std::function<void(const std::string &)> diagnostic)
        : context_(context), reflection_(reflection), outputRoot_(std::move(outputRoot)), packageName_(std::move(packageName)),
          provenance_(std::move(provenance)), diagnostic_(std::move(diagnostic))
    {
    }

    ArtifactResult ArtifactWriter::Write() const
    {
        ArtifactResult result;
        if (reflection_.status == ParseStatus::Failed)
        {
            result.error = "reflection input is failed";
            return result;
        }
        if (outputRoot_.empty() || packageName_.empty())
        {
            result.error = "output root and package name are required";
            return result;
        }
        if ((context_.Module().pointerWidth != 4 && context_.Module().pointerWidth != 8) ||
            (context_.Schema().fname.size != 4 && context_.Schema().fname.size != 8 && context_.Schema().fname.size != 12))
        {
            result.error = "target pointer width or FName size is invalid for SDK description generation";
            return result;
        }
        if (std::any_of(reflection_.types.begin(), reflection_.types.end(), [](const ir::TypeIR &type)
                        { return type.size < 0; }))
        {
            result.error = "negative reflected type size is invalid for SDK description generation";
            return result;
        }

        ArtifactProvenance provenance = provenance_;
        if (provenance.runId.empty())
        {
            const std::string seed = "nextdumper-artifact-run-v2\n" +
                                     std::to_string(std::chrono::system_clock::now().time_since_epoch().count()) + "\n" +
                                     std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
            provenance.runId = ::nextdumper::common::Sha256Hex(seed);
        }

        std::error_code error;
        std::filesystem::create_directories(outputRoot_, error);
        if (error)
        {
            result.error = "output root creation failed";
            return result;
        }
        const std::string packageStem = SanitizeIdentifier(packageName_, "Package");
        detail::GenerationReport report;
        const detail::SdkEmitter emitter(context_.Module(), context_.Schema(), context_.Binding(), reflection_);
        report.diagnostic = diagnostic_;
        const CppSymbols symbols = BuildCppSymbols(reflection_);
        TemporaryDirectory transaction;
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        for (int attempt = 0; attempt < 16; ++attempt)
        {
            const auto candidate = outputRoot_ / ("." + packageStem + ".tmp." + std::to_string(stamp) + "." + std::to_string(attempt));
            if (std::filesystem::create_directory(candidate, error))
            {
                transaction.path = candidate;
                break;
            }
            if (error == std::errc::file_exists)
                error.clear();
            else if (error)
                break;
        }
        if (transaction.path.empty())
        {
            result.error = "temporary output directory creation failed";
            return result;
        }
        // 相对产物根目录的路径，使用 '/' 分隔，使文件在落盘前即按消费者分组
        std::map<std::string, uintmax_t> fileSizes;
        const auto writeFile = [&](const std::string &relativeName, const auto &emit)
        {
            const std::filesystem::path path = transaction.path / relativeName;
            std::error_code directoryError;
            std::filesystem::create_directories(path.parent_path(), directoryError);
            if (directoryError)
            {
                result.error = "output directory creation failed: " + relativeName;
                return false;
            }
            std::array<char, 64 * 1024> buffer;
            std::ofstream stream;
            stream.rdbuf()->pubsetbuf(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            stream.open(path, std::ios::binary | std::ios::trunc);
            if (!stream.is_open())
            {
                result.error = "output file open failed: " + relativeName;
                return false;
            }
            emit(stream);
            stream.flush();
            if (!stream.good())
            {
                result.error = "output file write or flush failed: " + relativeName;
                return false;
            }
            stream.close();
            if (stream.fail())
            {
                result.error = "output file close failed: " + relativeName;
                return false;
            }
            std::error_code sizeError;
            const uintmax_t size = std::filesystem::file_size(path, sizeError);
            if (sizeError)
            {
                result.error = "output file size could not be determined: " + relativeName;
                return false;
            }
            fileSizes.emplace(relativeName, size);
            ++result.filesWritten;
            return true;
        };
        const ReflectionPartition partition = PartitionReflection(reflection_);
        // 头部文件按 UE 包切分：单个分片自成一体，索引文件只负责聚合 include
        std::vector<detail::SdkEmitter::SdkShard> typeShards = emitter.TypeShards(symbols);
        std::vector<detail::SdkEmitter::SdkShard> functionShards = emitter.FunctionShards();
        std::set<std::string> usedTypeNames, usedFunctionNames;
        const auto assignName = [](std::vector<detail::SdkEmitter::SdkShard> &shards, std::set<std::string> &used)
        {
            std::sort(shards.begin(), shards.end(), [](const auto &left, const auto &right)
                      { return left.package < right.package; });
            for (auto &shard : shards)
            {
                const std::string stem = SanitizeIdentifier(shard.package, "Package");
                std::string name = stem;
                size_t suffix = 1;
                while (!used.insert(name).second)
                    name = stem + "_" + std::to_string(++suffix);
                shard.fileName = std::move(name);
            }
        };
        assignName(typeShards, usedTypeNames);
        assignName(functionShards, usedFunctionNames);
        std::vector<std::string> typeNames, functionNames;
        for (const auto &shard : typeShards)
            typeNames.push_back(shard.fileName + ".hpp");
        for (const auto &shard : functionShards)
            functionNames.push_back(shard.fileName + ".hpp");
        if (!writeFile("sdk/SDK.hpp", [&](std::ostream &stream)
                       { emitter.SdkEntry(stream); }) ||
            !writeFile("sdk/BasicTypes.hpp", [&](std::ostream &stream)
                       { emitter.BasicTypes(stream, symbols); }) ||
            !writeFile("sdk/EngineLayouts.hpp", [&](std::ostream &stream)
                       { emitter.EngineLayouts(stream); }) ||
            !writeFile("sdk/Remote.hpp", [&](std::ostream &stream)
                       { emitter.Remote(stream); }) ||
            !writeFile("sdk/Binding.hpp", [&](std::ostream &stream)
                       { emitter.Binding(stream); }) ||
            !writeFile("sdk/Enums.hpp", [&](std::ostream &stream)
                       { emitter.Enums(stream, symbols); }) ||
            !writeFile("sdk/Types.hpp", [&](std::ostream &stream)
                       { emitter.TypesEntry(stream, typeNames); }) ||
            !writeFile("sdk/Metadata.hpp", [&](std::ostream &stream)
                       { emitter.Metadata(stream, symbols); }) ||
            !writeFile("sdk/Functions.hpp", [&](std::ostream &stream)
                       { emitter.FunctionsEntry(stream, functionNames); }))
            return result;
        for (const std::string_view path : detail::SdkEmitter::RemoteFiles())
        {
            const std::string relativeName = "sdk/" + std::string(path);
            if (!writeFile(relativeName, [&](std::ostream &stream)
                           { emitter.RemoteFile(path, stream); }))
                return result;
        }
        for (const auto &shard : typeShards)
        {
            const auto dependencies = emitter.DependenciesOf(shard, symbols);
            if (!writeFile("sdk/Types/" + shard.fileName + ".hpp", [&](std::ostream &stream)
                           { emitter.TypeShard(stream, symbols, shard, dependencies, report); }))
                return result;
        }
        for (const auto &shard : functionShards)
        {
            const std::vector<std::string> dependencies = emitter.FunctionShardDependencies(shard, symbols);
            if (!writeFile("sdk/Functions/" + shard.fileName + ".hpp", [&](std::ostream &stream)
                           { emitter.FunctionShard(stream, symbols, shard, dependencies, report); }))
                return result;
        }
        if (!writeFile("reflection.json", [&](std::ostream &stream)
                       { detail::ReflectionIndexJson(stream, context_, reflection_, partition, report); }))
            return result;
        for (const ReflectionPartition::Shard &shard : partition.shards)
            if (!writeFile("reflection/" + shard.fileName, [&](std::ostream &stream)
                           { detail::ReflectionShardJson(stream, reflection_, shard, report, symbols); }))
                return result;
        const ParseStatus status = reflection_.status == ParseStatus::Partial || report.Status() == ParseStatus::Partial
                                       ? ParseStatus::Partial
                                       : ParseStatus::Complete;
        result.reflectionStatus = reflection_.status;
        result.sdkStatus = report.Status();
        result.opaqueFields = report.opaqueFields;
        result.omittedFields = report.omittedFields;
        result.layoutWarnings = report.layoutWarnings;
        report.LogOmitted();
        result.generationDiagnostics = report.Summaries();
        const std::string artifactStem = packageStem + (status == ParseStatus::Partial ? ".partial" : "") +
                                         (provenance.runTimestamp.empty() ? std::string{} : "_" + provenance.runTimestamp) +
                                         "_" + ::nextdumper::common::Sha256Prefix(provenance.runId);
        const std::filesystem::path finalPath = outputRoot_ / artifactStem;
        if (std::filesystem::exists(finalPath, error))
        {
            result.error = "output directory already exists; refusing to replace it";
            return result;
        }
        if (error)
        {
            result.error = "output directory check failed: " + error.message();
            return result;
        }
        // manifest.json 最后写出，使 artifact_sizes 覆盖此前写出的全部文件；
        // manifest 自身的字节数在写出前无法得知，因此不在表内
        if (!writeFile("diagnostics.json", [&](std::ostream &stream)
                       { detail::DiagnosticsJson(stream, context_, reflection_, report, status); }) ||
            !writeFile("runtime.json", [&](std::ostream &stream)
                       { detail::RuntimeJson(stream, context_); }) ||
            !writeFile("manifest.json", [&](std::ostream &stream)
                       { detail::ManifestJson(stream, context_, reflection_, packageName_, provenance, report, status, fileSizes); }))
            return result;
        std::filesystem::rename(transaction.path, finalPath, error);
        if (error)
        {
            result.error = "output directory commit failed: " + error.message();
            return result;
        }
        transaction.committed = true;
        result.outputPath = finalPath;
        result.status = status;
        return result;
    }
} // namespace nextdumper::generation
