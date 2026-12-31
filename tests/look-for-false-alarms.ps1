# SPDX-License-Identifier: GPL-3.0-or-later
# Lets ICE scan about 50,000 different programs and thousands of archives, and none of them is
# malware. If a rule reports one, the rule is wrong. The script is for GitHub's machines: they have
# the tools of many companies on them, and it leaves a folder behind.
param(
    [Parameter(Mandatory)] [string] $IceExe,
    [string] $Folder = 'C:\', # on drive C:
    [int] $Minutes = 40 # after this time, no new part starts
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $IceExe).Path
$clock = [Diagnostics.Stopwatch]::StartNew()

# Reading the whole disk would take hours, so this only takes the programs and the archives, and
# each of them once. Windows' own folder comes at the end.
$endings = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$programs = 'exe dll sys ocx node pyd cpl scr com efi mui winmd ax drv rll xll'
$archives = 'zip jar war ear aar apk aab nupkg snupkg vsix whl egg docx xlsx pptx dotx odt ods epub xpi crx msix appx'
foreach ($ending in "$programs $archives".Split()) {
    $null = $endings.Add(".$ending")
}
$known = [Collections.Generic.HashSet[string]]::new()
$options = [IO.EnumerationOptions]@{ RecurseSubdirectories = $true; IgnoreInaccessible = $true; AttributesToSkip = 'ReparsePoint' }
$files = foreach ($file in [IO.DirectoryInfo]::new($Folder).EnumerateFiles('*', $options)) {
    if ($endings.Contains($file.Extension) -and -not $file.FullName.StartsWith('C:\Windows\') -and
        $known.Add("$($file.Name) $($file.Length)")) { $file }
}
"Found $($files.Count) different files after {0:N0} seconds" -f $clock.Elapsed.TotalSeconds

# Every part is a folder with second names for 5,000 of them, the small ones first. Windows
# doesn't allow that for some protected files.
$number = 0
$left_out = 0
foreach ($file in $files | Sort-Object Length) {
    $part = "C:\programs\$([Math]::Floor($number / 5000))"
    if ($number % 5000 -eq 0) { $null = New-Item -ItemType Directory $part }
    try {
        $null = New-Item -ItemType HardLink "$part\$number $($file.Name)" -Value $file.FullName
    } catch {
        ++$left_out
    }
    ++$number
}
"Gave them second names after {0:N0} seconds, except for $left_out" -f $clock.Elapsed.TotalSeconds

$parts = @((Get-ChildItem C:\programs -Directory | Sort-Object { [int] $_.Name }).FullName)
if ($Folder -eq 'C:\') { $parts += 'C:\Windows\System32', 'C:\Windows\SysWOW64' }
$wrong = 0
foreach ($part in $parts) {
    if ($clock.Elapsed.TotalMinutes -gt $Minutes) { "No time left for $part"; continue }
    $output = & $ice scan $part --threads 16
    $wrong += @($output -match '^(suspicious|malicious): ').Count
    "== $part"
    $output -match '^(suspicious|malicious|    |Checked|ICE also|Couldn)'
}
if ($wrong -gt 0) { throw "ICE reported $wrong harmless files" }
exit 0
