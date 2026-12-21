cmake_minimum_required(VERSION 3.22)

get_property(is_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(is_multi_config)
    set(CMAKE_CONFIGURATION_TYPES "Debug;Release" CACHE STRING "Build configurations" FORCE)
else()
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
    endif()
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS Debug Release)
    if(NOT CMAKE_BUILD_TYPE MATCHES "^(Debug|Release)$")
        message(FATAL_ERROR "CMAKE_BUILD_TYPE must be Debug or Release")
    endif()
endif()

project(NextDumper VERSION 0.1.0 LANGUAGES CXX)

if(NOT ANDROID)
    message(FATAL_ERROR "NextDumper currently supports Android only")
endif()

if(NOT CMAKE_ANDROID_ARCH_ABI MATCHES "^(arm64-v8a|armeabi-v7a)$")
    message(FATAL_ERROR "NextDumper currently supports arm64-v8a and armeabi-v7a only")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(NEXTDUMPER_PRODUCER_COMMIT "unknown")
set(NEXTDUMPER_PRODUCER_WORKTREE "unknown")
find_package(Git QUIET)
if(Git_FOUND)
    execute_process(COMMAND "${GIT_EXECUTABLE}" rev-parse --verify HEAD
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        RESULT_VARIABLE NEXTDUMPER_GIT_RESULT
        OUTPUT_VARIABLE NEXTDUMPER_GIT_COMMIT OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    if(NEXTDUMPER_GIT_RESULT STREQUAL "0" AND NEXTDUMPER_GIT_COMMIT MATCHES "^[0-9a-fA-F]+$")
        set(NEXTDUMPER_PRODUCER_COMMIT "${NEXTDUMPER_GIT_COMMIT}")
        execute_process(COMMAND "${GIT_EXECUTABLE}" status --porcelain --untracked-files=normal
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
            RESULT_VARIABLE NEXTDUMPER_GIT_STATUS_RESULT
            OUTPUT_VARIABLE NEXTDUMPER_GIT_STATUS OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET)
        if(NEXTDUMPER_GIT_STATUS_RESULT STREQUAL "0")
            if(NEXTDUMPER_GIT_STATUS STREQUAL "")
                set(NEXTDUMPER_PRODUCER_WORKTREE "clean")
            else()
                set(NEXTDUMPER_PRODUCER_WORKTREE "dirty")
            endif()
        else()
            message(WARNING "Git worktree status is unavailable; producer worktree remains unknown")
        endif()
    else()
        message(WARNING "Git revision is unavailable; producer identity remains unknown")
    endif()
else()
    message(WARNING "Git is unavailable; producer identity remains unknown")
endif()
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated/nextdumper")
configure_file(cmake/BuildInfo.hpp.in generated/nextdumper/BuildInfo.hpp @ONLY)
set(NEXTDUMPER_REMOTE_SDK_TEMPLATE_PATHS
    "${CMAKE_CURRENT_SOURCE_DIR}/include/nextdumper/decoding/NameTextCodec.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/nextdumper/decoding/DecodeDescriptor.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Memory.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Metadata.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Views.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Runtime.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeCore.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeObjects.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeNames.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeFields.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeScalars.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeReferences.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeContainers.hpp"
)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    ${NEXTDUMPER_REMOTE_SDK_TEMPLATE_PATHS})
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote.hpp"
    NEXTDUMPER_REMOTE_SDK_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/include/nextdumper/decoding/NameTextCodec.hpp"
    NEXTDUMPER_REMOTE_NAME_TEXT_CODEC_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/include/nextdumper/decoding/DecodeDescriptor.hpp"
    NEXTDUMPER_REMOTE_DECODE_DESCRIPTOR_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Memory.hpp"
    NEXTDUMPER_REMOTE_MEMORY_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Metadata.hpp"
    NEXTDUMPER_REMOTE_METADATA_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Views.hpp"
    NEXTDUMPER_REMOTE_VIEWS_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/Runtime.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeCore.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_CORE_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeObjects.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_OBJECTS_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeNames.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_NAMES_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeFields.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_FIELDS_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeScalars.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_SCALARS_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeReferences.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_REFERENCES_TEMPLATE)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/generation/templates/Remote/detail/RuntimeContainers.hpp"
    NEXTDUMPER_REMOTE_RUNTIME_CONTAINERS_TEMPLATE)
configure_file(cmake/RemoteSdkTemplates.hpp.in
    generated/nextdumper/RemoteSdkTemplates.hpp @ONLY)

option(NEXTDUMPER_STRIP_RELEASE "Strip symbols from Release executables" ON)

file(GLOB UE_ANALYSIS_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/analysis/*.cpp"
)

add_library(ue_analysis STATIC ${UE_ANALYSIS_SOURCES})
target_include_directories(ue_analysis PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(ue_analysis PUBLIC cxx_std_20)
target_compile_options(ue_analysis PRIVATE -Wall -Wextra -Wpedantic -Werror -fexceptions)

add_library(nextdumper_core STATIC
    src/app/AnalysisProposal.cpp
    src/app/CompatibilityDiagnosis.cpp
    src/app/MemoryPerformanceLog.cpp
    src/app/RuntimeSession.cpp
    src/binding/BindingBuilder.cpp
    src/binding/GlobalLocator.cpp
    src/binding/LayoutDiscovery.cpp
    src/binding/LayoutProbes.cpp
    src/binding/RuntimeBinding.cpp
    src/compat/GameProfiles.cpp
    src/common/Sha256.cpp
    src/generation/ArtifactWriter.cpp
    src/generation/ArtifactMetadata.cpp
    src/generation/GenerationReport.cpp
    src/generation/SdkEmitter.cpp
    src/generation/CppTypeResolver.cpp
    src/generation/JsonExport.cpp
    src/memory/CaptureMemorySource.cpp
    src/memory/MemoryScanner.cpp
    src/memory/ProcessInfo.cpp
    src/memory/RemoteMemorySource.cpp
    src/module/ElfFile.cpp
    src/module/ModuleCatalog.cpp
    src/module/ModuleImage.cpp
    src/module/ElfSymbols.cpp
    src/module/ElfSymbolQuery.cpp
    src/reflection/ReflectionReader.cpp
    src/reflection/ObjectSerialDiscovery.cpp
    src/reflection/ReflectionEvidenceLog.cpp
    src/reflection/RuntimeInspector.cpp
    src/reflection/RuntimeFieldPlanner.cpp
    src/reflection/RuntimeValueReader.cpp
    src/reflection/ReflectionLayout.cpp
    src/ue/ContainerLayout.cpp
    src/ue/ContainerReader.cpp
    src/ue/StorageLayout.cpp
    src/ue/EngineSchema.cpp
    src/ue/EngineVersion.cpp
    src/ue/FunctionSemantics.cpp
    src/ue/NameStoreReader.cpp
    src/ue/ObjectModelReader.cpp
    src/ue/ObjectStoreReader.cpp
    src/ue/SchemaCatalog.cpp
    src/ue/SchemaEnum.cpp
    src/ue/SchemaField.cpp
    src/ue/SchemaFunction.cpp
    src/ue/SchemaObject.cpp
    src/ue/SchemaProperty.cpp
    src/ue/SchemaSubtypes.cpp
    src/ue/SchemaResolver.cpp
    src/ue/SchemaStruct.cpp
    src/ue/SchemaSelection.cpp
)

target_include_directories(nextdumper_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
    PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}/generated"
)

target_compile_definitions(nextdumper_core PUBLIC _FILE_OFFSET_BITS=64)

target_compile_options(nextdumper_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
    -fexceptions
)
target_link_libraries(nextdumper_core PRIVATE ue_analysis)

add_executable(NextDumper src/app/main.cpp)
target_link_libraries(NextDumper PRIVATE nextdumper_core)
target_compile_options(NextDumper PRIVATE -Wall -Wextra -Wpedantic -Werror)

set(NEXTDUMPER_NATIVE_TARGETS ue_analysis nextdumper_core NextDumper)
foreach(target IN LISTS NEXTDUMPER_NATIVE_TARGETS)
    target_compile_options(${target} PRIVATE
        -UNDEBUG
        "$<$<CONFIG:Debug>:-O0>"
        "$<$<CONFIG:Release>:-O2>"
        "$<$<CONFIG:Release>:-flto=thin>"
        "$<$<CONFIG:Release>:-ffunction-sections>"
        "$<$<CONFIG:Release>:-fdata-sections>"
    )
endforeach()

target_link_options(NextDumper PRIVATE
    "$<$<CONFIG:Release>:-O2>"
    "$<$<CONFIG:Release>:-flto=thin>"
    "$<$<CONFIG:Release>:-Wl,--gc-sections>"
)
if(NEXTDUMPER_STRIP_RELEASE)
    target_link_options(NextDumper PRIVATE "$<$<CONFIG:Release>:-Wl,--strip-all>")
endif()
