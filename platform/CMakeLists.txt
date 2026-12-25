# Everything that talks to Windows lives here.
add_library(ice_platform STATIC
    include/ice/platform/background.h
    include/ice/platform/checked_files_store.h
    include/ice/platform/clock.h
    include/ice/platform/file_hash.h
    include/ice/platform/file_scan.h
    include/ice/platform/file_type.h
    include/ice/platform/file_walk.h
    include/ice/platform/live_scan.h
    include/ice/platform/parallel_scan.h
    include/ice/platform/paths.h
    include/ice/platform/quarantine.h
    include/ice/platform/signature.h
    include/ice/platform/text.h
    include/ice/platform/trusted_files.h
    include/ice/platform/windows_error.h
    src/background.cpp
    src/checked_files_store.cpp
    src/clock.cpp
    src/file_hash.cpp
    src/file_scan.cpp
    src/file_state.cpp
    src/file_state.h
    src/file_type.cpp
    src/file_walk.cpp
    src/folder_contents.cpp
    src/folder_contents.h
    src/folder_watch.cpp
    src/folder_watch.h
    src/live_scan.cpp
    src/open_file.cpp
    src/open_file.h
    src/parallel_scan.cpp
    src/paths.cpp
    src/quarantine.cpp
    src/sha256_stream.cpp
    src/sha256_stream.h
    src/signature.cpp
    src/text.cpp
    src/trusted_files.cpp
    src/unique_handle.h
    src/windows_error.cpp
)
target_include_directories(ice_platform PUBLIC include)
target_compile_definitions(ice_platform PUBLIC UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
target_link_libraries(ice_platform
    PUBLIC ice_engine
    PRIVATE ice_flags advapi32 bcrypt crypt32 ole32 shell32 shlwapi user32 uuid wintrust
)
