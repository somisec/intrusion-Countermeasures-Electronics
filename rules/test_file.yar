// SPDX-License-Identifier: GPL-3.0-or-later

// Every antivirus reports this file on purpose, so people can check that theirs
// works. It may have blank space at the end, so its hash alone isn't enough.
rule eicar_test_file {
    meta:
        description = "The EICAR test file, which is harmless"
        ice_verdict = "malicious"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EIC\x41R-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 and filesize <= 128
}
