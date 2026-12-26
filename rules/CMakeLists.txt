# The rules that come with ICE. They are part of the program, so there are no
# separate files that can get lost or that somebody can change.
file(GLOB rule_files CONFIGURE_DEPENDS *.yar)
if(ICE_YARA_X)
    file(GLOB yara_x_files CONFIGURE_DEPENDS yara-x/*.yar)
    file(GLOB family_files CONFIGURE_DEPENDS ../third_party/families/*.yar)
endif()

# This small program runs during the build. It checks the rules and turns them
# into C++ code.
add_executable(embed_rules embed_rules.cpp embedded_files.h)
target_link_libraries(embed_rules PRIVATE ice_rule_engine ice_flags)

set(embedded "${CMAKE_CURRENT_BINARY_DIR}/embedded_files.cpp")
add_custom_command(
    OUTPUT "${embedded}"
    COMMAND embed_rules "${embedded}" ${rule_files} ${yara_x_files} --families ${family_files}
    DEPENDS embed_rules ${rule_files} ${yara_x_files} ${family_files}
    COMMENT "Checking the rules and building them in"
    VERBATIM
)

add_library(ice_rules STATIC
    include/ice/builtin_rules.h
    builtin_rules.cpp
    embedded_files.h
    "${embedded}"
)
target_include_directories(ice_rules PUBLIC include PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(ice_rules PUBLIC ice_rule_engine PRIVATE ice_flags)
