# YARA-X runs the rules in the released version of ICE. It is written in Rust, so
# Rust's own build tool does the work. That tool downloads the parts of YARA-X from
# crates.io, and only accepts the versions and checksums in Cargo.lock.
find_program(CARGO cargo HINTS "$ENV{CARGO_HOME}/bin" "$ENV{USERPROFILE}/.cargo/bin")
if(NOT CARGO)
    message(FATAL_ERROR
        "YARA-X needs Rust. Install it from https://rustup.rs, open a new terminal and try "
        "again. Or build ICE with only its own rule engine: add -D ICE_YARA_X=OFF")
endif()

# "ice --version" shows it.
file(STRINGS Cargo.toml version REGEX "^version = \"=")
string(REGEX REPLACE "[^0-9.]" "" version "${version}")
set(YARA_X_VERSION "${version}" PARENT_SCOPE)

# Rust makes files with long names in here, and Microsoft's linker can't open a path
# with more than 259 characters. So this folder has a short name.
set(output "${CMAKE_BINARY_DIR}/rust")
string(LENGTH "${output}" length)
if(WIN32 AND length GREATER 115)
    message(WARNING
        "The path to this folder is very long. If building YARA-X stops with the error "
        "LNK1104, move the project to a folder with a shorter path")
endif()
set(library
    "${output}/release/${CMAKE_STATIC_LIBRARY_PREFIX}ice_yara_x${CMAKE_STATIC_LIBRARY_SUFFIX}")
add_custom_command(
    OUTPUT "${library}"
    COMMAND "${CMAKE_COMMAND}" -E env "CARGO_TARGET_DIR=${output}"
        "${CARGO}" build --release --locked
    DEPENDS Cargo.toml Cargo.lock .cargo/config.toml src/lib.rs
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    COMMENT "Building YARA-X. The first time takes several minutes"
    USES_TERMINAL
    VERBATIM
)
add_custom_target(build_yara_x DEPENDS "${library}")

add_library(yara_x STATIC IMPORTED GLOBAL)
add_dependencies(yara_x build_yara_x)
set_target_properties(yara_x PROPERTIES
    IMPORTED_LOCATION "${library}"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

# What Rust's standard library needs from the system. This command prints the list:
#     cargo rustc --release -- --print native-static-libs
if(WIN32)
    target_link_libraries(yara_x INTERFACE kernel32 ntdll userenv ws2_32 dbghelp)
else()
    target_link_libraries(yara_x INTERFACE gcc_s util rt pthread m dl c)
endif()
