# Everything that talks to Windows lives here.
add_library(ice_platform STATIC
    include/ice/platform/file_hash.h
    include/ice/platform/text.h
    include/ice/platform/windows_error.h
    src/file_hash.cpp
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
