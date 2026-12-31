# SPDX-License-Identifier: GPL-3.0-or-later
# Every program writes ZIP files a bit differently. So this packs the same files with all the
# programs on GitHub's machine, and ICE has to find something in each of these archives. After
# that, it tries archives that somebody makes to keep a scanner busy.
#
# Nothing in here is real malware.
param(
    [Parameter(Mandatory)] [string] $IceExe
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $IceExe).Path
$old_methods = (Resolve-Path "$PSScriptRoot\packed\pack_old_methods.py").Path
$work = "$env:RUNNER_TEMP\archives"
New-Item -ItemType Directory "$work\files\tools", "$work\good", "$work\bad" | Out-Null
Set-Location $work
[Environment]::CurrentDirectory = $work
Set-Content files\readme.txt ('nothing to see here ' * 100)
Set-Content files\tools\fake-virus.txt ('pretend this is a virus ' * 100)
& $ice hash files\tools\fake-virus.txt | Set-Content list.txt

'== Archives from many programs'
Compress-Archive files\* good\powershell.zip
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory("$work\files", "$work\good\dotnet.zip")
C:\Windows\System32\tar.exe -a -c -f good\tar.zip files
python -m zipfile -c good\python.zip files
jar --create --file good\java.jar -C files .
7z a good\7-zip.zip .\files\* | Out-Null
7z a -mm=Deflate64 good\deflate64.zip .\files\* | Out-Null
7z a -mx=0 good\stored.zip .\files\* | Out-Null
Compress-Archive good\7-zip.zip good\archive-in-an-archive.zip
python $old_methods files\tools\fake-virus.txt good
$git = [IO.File]::ReadAllBytes('C:\Program Files\Git\cmd\git.exe')
[IO.File]::WriteAllBytes("$work\good\program-with-an-archive.exe", $git + [IO.File]::ReadAllBytes("$work\good\java.jar"))
[IO.File]::WriteAllBytes("$work\good\two-archives.zip", [IO.File]::ReadAllBytes("$work\good\tar.zip") + [IO.File]::ReadAllBytes("$work\good\dotnet.zip"))
$archives = Get-ChildItem good
$output = & $ice scan good --hashes list.txt
$output
foreach ($archive in $archives) {
    $place = [Array]::IndexOf($output, "malicious: $($archive.FullName)")
    if ($place -lt 0 -or $output[$place + 1] -notmatch '^    in (.*[/\\])?fake-virus.txt: hash list: ') {
        throw "ICE doesn't see what is in $($archive.Name)"
    }
}

'== Archives that ICE can only look into halfway'
7z a -psecret bad\password.zip .\files\* | Out-Null
7z a -psecret -mem=AES256 bad\better-password.zip .\files\* | Out-Null
7z a -mm=LZMA bad\lzma.zip .\files\* | Out-Null
$output = & $ice scan bad --hashes list.txt --show-errors
$output
if ($LASTEXITCODE -ne 4) { throw "Expected exit code 4, but got $LASTEXITCODE" }
if (($output -match 'need a password').Count -ne 2) { throw "ICE doesn't say that it needs a password" }
if (-not ($output -match "a way that ICE doesn't know")) { throw "ICE doesn't say that it can't unpack a file" }

# This is how the famous 42.zip works: a file full of zeros, 16 archives with it in another one, 16
# of those in the next one, and so on. All of it together is larger than any disk.
'== A zip bomb'
New-Item -ItemType Directory bomb | Out-Null
$zeros = [IO.File]::Create("$work\bomb\0")
$zeros.SetLength(1GB)
$zeros.Close()
7z a -mx=5 bomb\next.zip .\bomb\0 | Out-Null
Remove-Item bomb\0
foreach ($level in 1..4) {
    foreach ($i in 1..16) { Copy-Item bomb\next.zip "bomb\$i.zip" }
    Remove-Item bomb\next.zip
    7z a next.zip .\bomb\* | Out-Null
    Remove-Item bomb\*
    Move-Item next.zip bomb\next.zip
}
"It has $((Get-Item bomb\next.zip).Length) bytes, and unpacks to $([Math]::Pow(16, 4)) GB"
$time = Measure-Command { $output = & $ice scan bomb }
$output
"ICE needed $($time.TotalSeconds) seconds"
if ($LASTEXITCODE -ne 3 -or -not ($output -match 'it unpacks to far more')) { throw 'ICE should warn about it' }
if ($time.TotalSeconds -gt 60) { throw 'ICE should stop much earlier' }

# Every thread unpacks its own archive here, and none of them may keep a whole file in memory.
'== Large archives with 16 threads and little memory'
New-Item -ItemType Directory large | Out-Null
$random = [byte[]]::new(150MB)
[Random]::new(1).NextBytes($random)
$random[0], $random[1] = 0x4D, 0x5A # like a program
[IO.File]::WriteAllBytes("$work\large.bin", $random)
7z a -mx=1 large\1.zip large.bin C:\Windows\explorer.exe 'C:\Program Files\Git\mingw64\bin\*.dll' | Out-Null
foreach ($i in 2..16) { Copy-Item large\1.zip "large\$i.zip" }
$scan = Start-Process $ice scan, large, --threads, 16 -PassThru -NoNewWindow
$most = @{ 'ice' = 0; 'ice-worker' = 0 }
while (-not $scan.HasExited) {
    foreach ($process in Get-Process ice, ice-worker -ErrorAction Ignore) {
        $most[$process.Name] = [Math]::Max($most[$process.Name], $process.PeakWorkingSet64)
    }
    Start-Sleep -Milliseconds 20
}
"ice.exe needed up to {0:N0} MB, and ice-worker.exe {1:N0} MB" -f ($most['ice'] / 1MB), ($most['ice-worker'] / 1MB)
if ($most['ice'] -gt 40MB) { throw 'ice.exe should need less than 40 MB' }
if ($most['ice-worker'] -gt 250MB) { throw 'ice-worker.exe should need less than 250 MB' }

Set-Location $env:GITHUB_WORKSPACE
[Environment]::CurrentDirectory = $env:GITHUB_WORKSPACE
Remove-Item $work -Recurse -Force
exit 0
