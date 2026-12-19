cmake_minimum_required(VERSION 3.22.1)
project(kixcapstone LANGUAGES C CXX)

include(FetchContent)

# Capstone is built from its pinned upstream source for every Android ABI.
# This app build intentionally enables only MIPS to keep the APK compact and
# focus the native engine on PS2 / Emotion Engine executable analysis.
add_compile_options(-Os -ffunction-sections -fdata-sections)
set(CAPSTONE_BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_LEGACY_TESTS OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTOOL OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTEST OFF CACHE BOOL "" FORCE)
set(CAPSTONE_INSTALL OFF CACHE BOOL "" FORCE)
set(CAPSTONE_ARCHITECTURE_DEFAULT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_ARM_SUPPORT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_AARCH64_SUPPORT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_MIPS_SUPPORT ON CACHE BOOL "" FORCE)
set(CAPSTONE_X86_SUPPORT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_PPC_SUPPORT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_RISCV_SUPPORT OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_DIET OFF CACHE BOOL "" FORCE)
set(CAPSTONE_USE_DEFAULT_ALLOC ON CACHE BOOL "" FORCE)

FetchContent_Declare(
    capstone
    GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
    GIT_TAG 6.0.0-Alpha11
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(capstone)

add_library(kixcapstone SHARED capstone_jni.cpp)
target_compile_features(kixcapstone PRIVATE cxx_std_17)
target_include_directories(kixcapstone PRIVATE ${capstone_SOURCE_DIR}/include)
target_link_libraries(kixcapstone PRIVATE capstone_static log)
target_compile_options(kixcapstone PRIVATE -Os -ffunction-sections -fdata-sections)
target_link_options(kixcapstone PRIVATE -Wl,--gc-sections -Wl,-s)
set_target_properties(kixcapstone PROPERTIES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
)
