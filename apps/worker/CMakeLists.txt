# WIN32 means that this is no console program. A console is another program, and the sandbox
# doesn't let this one start any.
add_executable(ice-worker WIN32 main.cpp)
ice_program(ice-worker "ICE antivirus sandbox")
target_link_libraries(ice-worker PRIVATE ice_scan_service ice_rules ice_flags)
