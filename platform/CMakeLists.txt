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
    include/ice/platform/program_check.h
    include/ice/platform/program_reporter.h
    include/ice/platform/program_watch.h
    include/ice/platform/quarantine.h
    include/ice/platform/scan_worker.h
    include/ice/platform/script_check.h
    include/ice/platform/script_service.h
    include/ice/platform/signature.h
    include/ice/platform/startup.h
    include/ice/platform/text.h
    include/ice/platform/trusted_files.h
    include/ice/platform/windows_error.h
    src/accounts.h
    src/background.cpp
    src/checked_files_store.cpp
    src/clock.cpp
    src/com.h
    src/drive_names.cpp
    src/drive_names.h
    src/file_finder.cpp
    src/file_finder.h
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
    src/known_folder.h
    src/live_scan.cpp
    src/locked_process.cpp
    src/locked_process.h
    src/news_listener.cpp
    src/news_listener.h
    src/open_file.cpp
    src/open_file.h
    src/parallel_scan.cpp
    src/paths.cpp
    src/pipe.cpp
    src/pipe.h
    src/processor.h
    src/program_check.cpp
    src/program_pipe.cpp
    src/program_pipe.h
    src/program_reporter.cpp
    src/program_watch.cpp
    src/protected_folder.cpp
    src/protected_folder.h
    src/quarantine.cpp
    src/registry_key.cpp
    src/registry_key.h
    src/report_session.cpp
    src/report_session.h
    src/running_program.cpp
    src/running_program.h
    src/scan_worker.cpp
    src/script_check.cpp
    src/script_pipe.h
    src/script_service.cpp
    src/sha256_stream.cpp
    src/sha256_stream.h
    src/signature.cpp
    src/startup.cpp
    src/startup_places.h
    src/startup_registry.cpp
    src/startup_services.cpp
    src/startup_tasks.cpp
    src/startup_wmi.cpp
    src/text.cpp
    src/trusted_files.cpp
    src/unique_handle.h
    src/windows_error.cpp
)
target_include_directories(ice_platform PUBLIC include)
target_compile_definitions(ice_platform PUBLIC
    UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN ICE_VERSION="${ice_version}")
target_link_libraries(ice_platform
    PUBLIC ice_engine
    PRIVATE ice_flags advapi32 bcrypt crypt32 ntdll ole32 oleaut32 shell32 shlwapi taskschd user32 userenv
            uuid wbemuuid wintrust
)

# Looks into files. Only ice-worker.exe has this in it, because it runs in the sandbox.
add_library(ice_scan_service STATIC
    include/ice/platform/scan_service.h
    src/contents_inspector.cpp
    src/contents_inspector.h
    src/file_contents.cpp
    src/file_contents.h
    src/file_inspector.cpp
    src/file_inspector.h
    src/scan_service.cpp
)
target_link_libraries(ice_scan_service
    PUBLIC ice_platform ice_rule_engine
    PRIVATE ice_model ice_flags
)
