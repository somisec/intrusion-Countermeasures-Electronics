add_executable(ice-worker main.cpp)
ice_program(ice-worker "ICE antivirus sandbox")
target_link_libraries(ice-worker PRIVATE ice_scan_service ice_rules ice_flags)
