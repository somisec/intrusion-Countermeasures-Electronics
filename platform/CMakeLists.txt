# Everything that talks to Windows lives here.
add_library(ice_platform STATIC
    include/ice/platform/file_hash.h
    include/ice/platform/file_scan.h
    include/ice/platform/file_walk.h
    include/ice/platform/parallel_scan.h
    include/ice/platform/paths.h
    include/ice/platform/text.h
    include/ice/platform/windows_error.h
    src/file_hash.cpp
    src/file_scan.cpp
    src/file_walk.cpp
    src/parallel_scan.cpp
    src/paths.cpp
    src/text.cpp
    src/unique_handle.h
    src/windows_error.cpp
)
target_include_directories(ice_platform PUBLIC include)
target_compile_definitions(ice_platform PUBLIC UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(ice_platform
    PUBLIC ice_engine
    PRIVATE ice_flags bcrypt
)
