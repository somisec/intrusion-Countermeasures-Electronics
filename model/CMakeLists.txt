# This small program runs during the build. It checks a learned model and turns it
# into C++ code.
add_executable(embed_model embed_model.cpp model_data.h)
target_link_libraries(embed_model PRIVATE ice_parsers ice_flags)

# A library that asks the model in a text file. The model becomes a part of the
# program, so there is nothing to load, and nothing that somebody can exchange.
function(add_model library file)
    set(embedded "${CMAKE_CURRENT_BINARY_DIR}/${library}.cpp")
    add_custom_command(
        OUTPUT "${embedded}"
        COMMAND embed_model "${embedded}" "${file}"
        DEPENDS embed_model "${file}"
        COMMENT "Checking the learned model and building it in"
        VERBATIM
    )
    set(folder "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
    add_library(${library} STATIC
        "${folder}/include/ice/learned_model.h"
        "${folder}/learned_model.cpp"
        "${folder}/model_data.h"
        "${embedded}"
    )
    target_include_directories(${library} PUBLIC "${folder}/include" PRIVATE "${folder}")
    target_link_libraries(${library} PUBLIC ice_parsers PRIVATE ice_flags)
endfunction()

add_model(ice_model "${CMAKE_CURRENT_SOURCE_DIR}/programs.txt")
