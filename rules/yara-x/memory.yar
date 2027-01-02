// SPDX-License-Identifier: GPL-3.0-or-later

// Scripts that carry a program for the processor, and start it without ever writing it into a
// file. A scan of the disk can't find that. But the script needs a few functions of Windows for
// it, and it has to name them.
//
// Some texts name them too, so a name only counts if the script uses it: VirtualAlloc( or
// VirtualAlloc.Invoke( or (... VirtualAlloc)
//
// Every second program uses the same functions. So there also has to be a sign that it's a script,
// and not the source code of a program.

rule script_runs_machine_code {
    meta:
        description = "A script that puts hidden machine code into the memory and runs it"
        ice_about = "scripts"
        ice_when_running = "malicious"
        ice_in_large_files = "clean"
    strings:
        $program = "MZ"
        // A place in the memory that is allowed to run ...
        $memory = /(VirtualAll\x6Fc(2|Ex|ExNuma)?|AllocateVirtualMemory|VirtualPr\x6Ftect(Ex)?|MapViewOfS\x65ction|HeapCr\x65ate)["']?(\(|\)|\.Invoke)/ nocase
        // ... a way to bring the code there ...
        $copy1 = /Marshal(\]::|\.)(C\x6Fpy|WriteB\x79te|WriteInt(16|32|64))\(/ nocase
        $copy2 = /(WriteProcessM\x65mory|WriteVirtualM\x65mory|RtlMoveM\x65mory|RtlCopyM\x65mory)["']?(\(|\)|\.Invoke)/ nocase
        // ... and something that starts it. Many functions of Windows do that on the side.
        $start1 = /(CreateThr\x65ad(Ex)?|CreateRemoteThr\x65ad(Ex)?|CreateUserThr\x65ad|QueueUserA\x50C2?|QueueApcThr\x65ad(Ex)?|SetThreadC\x6Fntext|EnumSystemLoc\x61les[AW]?|CallWindowPr\x6Fc[AW]?)["']?(\(|\)|\.Invoke)/ nocase
        $start2 = /GetDelegateForFunctionPo\x69nter\(/ nocase
        // PowerShell, a macro in Office, or the list that Windows makes of what a macro does.
        $script1 = /\bAdd-Type\b|Runtime\.InteropServices\.Marshal\]::|GetDelegateForFunctionPo\x69nter\(/ nocase
        $script2 = /\bDeclare\s{1,5}(PtrSafe\s{1,5})?Function\s{1,5}\w{1,40}\s{1,5}Lib\b/ nocase
        $script3 = /VirtualAll\x6Fc(Ex)?\("[^"\r\n]{1,40}"[,)]/ nocase
    condition:
        not $program at 0 and $memory and any of ($copy*) and any of ($start*) and any of ($script*)
}
