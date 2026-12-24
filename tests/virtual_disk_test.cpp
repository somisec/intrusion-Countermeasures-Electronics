// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/virtual_disk.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool check(std::string_view extension, const std::string& start)
{
    return ice::is_virtual_disk(extension, std::vector<std::uint8_t>(start.begin(), start.end()));
}

// The first bytes of a disk that VirtualBox has made.
std::string virtualbox_disk()
{
    std::string start = "<<< Oracle VM VirtualBox Disk Image >>>\n";
    start.resize(64);
    return start + "\x7F\x10\xDA\xBE" + std::string("\x01\0\x01\0", 4);
}

TEST(VirtualDisk, KnowsTheUsualKinds)
{
    EXPECT_TRUE(check(".vdi", virtualbox_disk()));
    EXPECT_TRUE(check(".VDI", virtualbox_disk()));
    EXPECT_TRUE(check(".sav", "\x7FVirtualBox SavedState V2.0\n"));
    EXPECT_TRUE(check(".vmdk", "KDMV and more"));
    EXPECT_TRUE(check(".qcow2", "QFI\xFB and more"));
    EXPECT_EQ(virtualbox_disk().size(), ice::start_of_virtual_disk);

    for (const char* const name : {".vdi", ".VDI", ".sav", ".vmdk", ".qcow2"}) {
        EXPECT_TRUE(ice::has_name_of_virtual_disk(name)) << name;
    }
    for (const char* const name : {".php", ".vhdx", ".vd", ""}) {
        EXPECT_FALSE(ice::has_name_of_virtual_disk(name)) << name;
    }
}

// The name and the contents both have to fit. PHP, for example, runs its code even if
// something else comes first.
TEST(VirtualDisk, IsNotFooledByHalfOfIt)
{
    EXPECT_FALSE(check(".php", virtualbox_disk() + "<?php echo 1; ?>"));
    EXPECT_FALSE(check(".exe", virtualbox_disk()));
    EXPECT_FALSE(check("", virtualbox_disk()));
    EXPECT_FALSE(check(".vdi", "MZ"));
    EXPECT_FALSE(check(".vdi", ""));
    EXPECT_FALSE(check(".vdi", virtualbox_disk().substr(0, 67)));
    EXPECT_FALSE(check(".vdi", "KDMV and more"));
    EXPECT_FALSE(check(".vdix", virtualbox_disk()));
}

// Windows can open these two on its own, so they can bring malware to the PC.
TEST(VirtualDisk, LeavesDisksForWindowsToTheRules)
{
    EXPECT_FALSE(check(".vhdx", "vhdxfile"));
    EXPECT_FALSE(check(".iso", std::string(100, '\0')));
}

} // namespace
