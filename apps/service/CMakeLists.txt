# Windows starts this one together with the PC, see platform/include/ice/platform/program_check.h.
add_executable(ice-service main.cpp)
ice_program(ice-service "ICE antivirus programs")
target_link_libraries(ice-service PRIVATE ice_platform ice_flags advapi32)
