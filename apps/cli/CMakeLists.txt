add_executable(ice main.cpp)
target_compile_definitions(ice PRIVATE ICE_VERSION="${PROJECT_VERSION}")
target_link_libraries(ice PRIVATE ice_platform ice_flags)
