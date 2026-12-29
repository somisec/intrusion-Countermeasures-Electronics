// SPDX-License-Identifier: GPL-3.0-or-later
//
// Throws damaged programs at the parser for Windows programs, and sends whatever it finds
// through the messages between the worker and ICE.
#include "../tests/test_program.h"
#include "ice/byte_io.h"
#include "ice/contents.h"
#include "ice/learned_model.h"
#include "ice/program_reader.h"
#include "ice/scan_messages.h"
#include "ice/score.h"
#include "ice/signs.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <variant>

namespace {

void check(bool is_true)
{
    if (!is_true) {
        std::abort();
    }
}

std::string intact_program(unsigned int seed)
{
    TestProgram program;
    program.is_64_bit = (seed & 1) != 0;
    program.is_library = (seed & 2) != 0;
    program.sections = {{".text", "code", TestProgram::can_run}};
    program.imports = {{"KERNEL32.dll", {"ReadFile", "#23"}}, {"USER32.dll", {"MessageBoxW"}}};
    if ((seed & 4) != 0) {
        program.delayed_imports = {{"WS2_32.dll", {"#23", "send"}}};
    }
    if ((seed & 8) != 0) {
        program.exports = {{"one", ""}, {"", ""}, {"three", "NTDLL.RtlAllocateHeap"}};
    }
    if ((seed & 16) != 0) {
        program.overlay = "more data";
        program.signature = "signature";
    }
    return program.build();
}

} // namespace

// Random data hardly ever starts like a program. So this begins with programs that are intact,
// and comes back to them now and then.
extern "C" std::size_t LLVMFuzzerMutate(std::uint8_t* data, std::size_t size, std::size_t most);
extern "C" std::size_t LLVMFuzzerCustomMutator(std::uint8_t* data, std::size_t size,
                                               std::size_t most, unsigned int seed)
{
    if (size < 64 || seed % 5000 == 0) {
        const std::string program = intact_program(seed / 5000);
        if (program.size() <= most) {
            std::ranges::copy(program, data);
            return program.size();
        }
    }
    return LLVMFuzzerMutate(data, size, most);
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    ice::MemoryContents contents({data, size});
    ice::FileReport report;
    try {
        // A damaged list often goes on until the limit. With a lower one, there is time for many
        // more programs.
        report.program = read_program(contents, {.functions = 500, .text = 20'000, .reads = 200});
    } catch (const ice::DamagedData&) {
        return 0; // that's the right answer to nonsense
    }
    report.signs = find_signs(*report.program);
    report.learned = ask_model(*report.program);
    for (const ice::ProgramSection& section : report.program->sections) {
        check(section.in_file.start + section.in_file.size <= size);
    }
    check(report.program->overlay.size <= size);

    // Whatever the parser says, ICE has to accept it from an honest worker.
    const auto answer = ice::read_worker_answer(to_bytes(ice::WorkerAnswer(report)));
    check(std::get<ice::FileReport>(answer).program == report.program);
    check(std::get<ice::FileReport>(answer).signs == report.signs);
    check(std::get<ice::FileReport>(answer).learned == report.learned);
    check(score_of(report.signs, report.learned, {}).points >= 0);
    return 0;
}
