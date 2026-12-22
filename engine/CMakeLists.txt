# The scan engine. It takes bytes in and gives a verdict out.
# No Windows headers in here: the Linux build in GitHub Actions checks that.
add_library(ice_engine STATIC
    include/ice/bounded_queue.h
    include/ice/hash_list.h
    include/ice/sha256.h
    include/ice/verdict.h
    src/hash_list.cpp
    src/sha256.cpp
    src/verdict.cpp
)
target_include_directories(ice_engine PUBLIC include)
target_link_libraries(ice_engine PRIVATE ice_flags)
