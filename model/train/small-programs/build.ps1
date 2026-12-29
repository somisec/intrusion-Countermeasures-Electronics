# SPDX-License-Identifier: GPL-3.0-or-later
# Builds small programs in many languages and in many ways, the way somebody does who is learning
# to program. From the outside, these look a lot like malware: there is no icon, no version and
# not much code. So the learned model has to see some of them.
#
# This is for GitHub's Windows machine, because it has most of the compilers. build.sh makes more
# programs with MinGW.
param([Parameter(Mandatory)] [string] $Out)
$ErrorActionPreference = 'Continue' # one missing compiler is no reason to stop
$sources = @(Get-ChildItem "$PSScriptRoot\*" -Include *.cpp, *.c)
$null = New-Item -ItemType Directory $Out, work -Force
$Out = (Resolve-Path $Out).Path
Set-Location work

# C and C++ with Visual Studio. The first two ways are the ones that it suggests.
$studio = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath
$ways = @{
    debug = 'cl /MDd /Od /ZI /JMC', '/INCREMENTAL /MANIFEST:EMBED'
    release = 'cl /MD /O2 /GL', '/MANIFEST:EMBED'
    plain = 'cl', ''
    static = 'cl /MT /O2 /GL', ''
    small = 'cl /MT /O1', ''
    clang = 'clang-cl /MT /O2 /D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH', ''
}
foreach ($bits in 32, 64) {
    $commands = @("call `"$studio\VC\Auxiliary\Build\vcvars$bits.bat`"")
    foreach ($source in $sources) {
        $options = '/nologo /EHsc'
        if ($source.Extension -eq '.cpp') { $options += ' /std:c++20' }
        $ending = 'exe'
        if (Select-String dllexport $source -Quiet) { $options += ' /LD'; $ending = 'dll' }
        foreach ($way in $ways.Keys) {
            $compiler, $link = $ways[$way]
            if ($way -eq 'clang') { $compiler += " -m$bits" }
            $commands += "$compiler $options `"$source`" /Fe:`"$Out\vs$bits-$way-$($source.BaseName).$ending`" /link $link"
        }
    }
    Set-Content build.cmd $commands
    cmd /c build.cmd | Select-String error
}

# The same with MinGW
$libraries = '-lwinhttp', '-lws2_32', '-lbcrypt', '-lcomctl32', '-lcomdlg32', '-lopengl32', '-lgdi32', '-luser32', '-ladvapi32'
$ways = @{ debug = @('-g'); plain = @(); release = '-O2', '-s'; small = '-static', '-Os', '-s' }
foreach ($source in $sources) {
    $compiler, $options = if ($source.Extension -eq '.cpp') { 'g++', '-std=c++20' } else { 'gcc' }
    $options = @($options) + $(if (Select-String wWinMain $source -Quiet) { '-municode' }) + $(if (Select-String WinMain $source -Quiet) { '-mwindows' })
    $ending = 'exe'
    if (Select-String dllexport $source -Quiet) { $options += '-shared'; $ending = 'dll' }
    $options = @($options | Where-Object { $_ })
    foreach ($way in $ways.Keys) {
        $more = $ways[$way]
        & $compiler $source @options @more @libraries -o "$Out\mingw-$way-$($source.BaseName).$ending"
    }
}

# C#. What Windows starts here isn't a program for .NET. It only looks for .NET, and then it
# starts the real one.
foreach ($kind in 'console', 'winforms', 'wpf') {
    dotnet new $kind -o "cs-$kind" | Out-Null
    dotnet build "cs-$kind" -o "cs-$kind-build" | Out-Null
    Copy-Item "cs-$kind-build\cs-$kind.exe" $Out
    dotnet publish "cs-$kind" -r win-x64 --self-contained -p:PublishSingleFile=true -o "cs-$kind-single" | Out-Null
    Copy-Item "cs-$kind-single\cs-$kind.exe" "$Out\cs-$kind-single.exe"
}
dotnet publish cs-console -r win-x64 -p:PublishAot=true -o cs-console-native | Out-Null
Copy-Item cs-console-native\cs-console.exe "$Out\cs-console-native.exe"

# Go
$programs = @{
    hello = 'fmt.Println("hello")'
    files = 'list, _ := os.ReadDir("."); for _, file := range list { fmt.Println(file.Name()) }'
    server = 'http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "hello") }); http.ListenAndServe(":8080", nil)'
    run = 'text, _ := exec.Command("whoami").Output(); fmt.Println(string(text))'
}
$imports = @{ hello = '"fmt"'; files = '"fmt"; "os"'; server = '"fmt"; "net/http"'; run = '"fmt"; "os/exec"' }
foreach ($name in $programs.Keys) {
    Set-Content "$name.go" "package main; import ($($imports[$name])); func main() { $($programs[$name]) }"
    foreach ($processor in 'amd64', '386', 'arm64') {
        $env:GOARCH = $processor
        go build -o "$Out\go-$processor-$name.exe" "$name.go"
        go build -ldflags '-s -w' -o "$Out\go-$processor-small-$name.exe" "$name.go"
        go build -ldflags '-s -w -H=windowsgui' -o "$Out\go-$processor-window-$name.exe" "$name.go"
    }
}
$env:GOARCH = 'amd64'

# Rust
$programs = @{
    hello = 'println!("hello");'
    files = 'for file in std::fs::read_dir(".").unwrap() { println!("{:?}", file.unwrap().path()); }'
    threads = 'let all: Vec<_> = (1..9).map(|i| std::thread::spawn(move || println!("{i}"))).collect(); for one in all { one.join().unwrap(); }'
}
foreach ($name in $programs.Keys) {
    Set-Content "$name.rs" "fn main() { $($programs[$name]) }"
    rustc "$name.rs" -o "$Out\rust-debug-$name.exe"
    rustc "$name.rs" -O -C strip=symbols -o "$Out\rust-$name.exe"
    rustc "$name.rs" -C opt-level=z -C strip=symbols -C lto -C target-feature=+crt-static -o "$Out\rust-small-$name.exe"
}

# Python, packed into a program. Many harmless tools are made like this, and a lot of malware too.
pip install --quiet pyinstaller cx_Freeze nuitka requests pillow pygame numpy
$programs = @{
    hello = 'print("hello")'
    window = "import json, sqlite3, tkinter, urllib.request`ntkinter.Tk().mainloop()"
    download = "import requests, sys`nopen('page.html', 'wb').write(requests.get(sys.argv[1], timeout=10).content)"
    picture = "import sys`nfrom PIL import Image`nImage.open(sys.argv[1]).resize((640, 480)).save('small.png')"
    game = "import pygame`npygame.init()`npygame.display.set_mode((640, 480))"
    table = "import numpy`nprint(numpy.random.rand(5, 5).round(2))"
}
foreach ($name in $programs.Keys) {
    Set-Content "$name.py" $programs[$name]
    pyinstaller --log-level ERROR --onefile "$name.py" --name "python-$name" --distpath $Out
    pyinstaller --log-level ERROR --onefile --noconsole "$name.py" --name "python-window-$name" --distpath $Out
    pyinstaller --log-level ERROR --onedir "$name.py" --name "python-folder-$name"
    Copy-Item "dist\python-folder-$name\python-folder-$name.exe" $Out
}
cxfreeze --script hello.py --target-dir cx-hello | Out-Null
Copy-Item cx-hello\hello.exe "$Out\cx-hello.exe"
python -m nuitka --onefile --assume-yes-for-downloads --output-dir=nuitka --output-filename=nuitka-hello.exe hello.py | Out-Null
Copy-Item nuitka\nuitka-hello.exe $Out

# Everything else has to be installed first.
choco install autohotkey autoit.commandline bun deno freepascal innosetup ldc nim nsis zig -y --no-progress --limit-output | Out-Null
Import-Module "$env:ChocolateyInstall\helpers\chocolateyProfile.psm1"
Update-SessionEnvironment

# The scripts for AutoIt become a program that also attackers like.
$aut2exe = Get-ChildItem "$env:ChocolateyInstall\lib\autoit.commandline" -Recurse -Filter Aut2exe.exe | Select-Object -First 1
Set-Content hello.au3 'ConsoleWrite("hello")'
Set-Content files.au3 "Run(`"notepad.exe`")`nFileWrite(`"text.txt`", @ComputerName)"
foreach ($name in 'hello', 'files') {
    foreach ($way in @{ '' = '/nopack' }, @{ '-32' = '/nopack /x86' }, @{ '-packed' = '/pack' }) {
        Start-Process $aut2exe.FullName "/in $name.au3 /out $Out\autoit$($way.Keys)-$name.exe $($way.Values)" -Wait
    }
}
$ahk2exe = Get-ChildItem "$env:ProgramFiles\AutoHotkey" -Recurse -Filter Ahk2Exe.exe | Select-Object -First 1
Set-Content hello.ahk 'MsgBox "hello"'
foreach ($base in Get-ChildItem "$env:ProgramFiles\AutoHotkey\v2\AutoHotkey*.exe") {
    if ($ahk2exe) { Start-Process $ahk2exe.FullName "/in hello.ahk /out $Out\$($base.BaseName).exe /base `"$base`"" -Wait }
}

# Programs that make installers
foreach ($name in 'hello', 'server') {
    $program = "$Out\go-amd64-$name.exe"
    foreach ($way in '7z', '7zCon') { 7z a "-sfx$way.sfx" "$Out\$way-$name.exe" $program | Out-Null }
    Set-Content "$name.nsi" "OutFile $Out\nsis-$name.exe`nInstallDir `$TEMP`nSection`nSetOutPath `$INSTDIR`nFile $program`nSectionEnd"
    & "${env:ProgramFiles(x86)}\NSIS\makensis.exe" /V2 "$name.nsi"
    Set-Content "$name.iss" "[Setup]`nAppName=$name`nAppVersion=1`nDefaultDirName={tmp}`nOutputDir=$Out`nOutputBaseFilename=inno-$name`n[Files]`nSource: $program; DestDir: {app}"
    & (Get-ChildItem "${env:ProgramFiles(x86)}\Inno Setup*\ISCC.exe", "$env:ProgramFiles\Inno Setup*\ISCC.exe" | Select-Object -First 1).FullName /Q "$name.iss"
}

# And some more languages
Set-Content one.nim 'echo "hello"'
nim compile -d:release --verbosity:0 --hints:off "-o:$Out\nim.exe" one.nim
nim compile -d:danger --opt:size --app:gui --verbosity:0 --hints:off "-o:$Out\nim-small.exe" one.nim
Set-Content one.zig 'const std = @import("std"); pub fn main() void { std.debug.print("hello", .{}); }'
zig build-exe one.zig "-femit-bin=$Out\zig.exe"
zig build-exe one.zig -O ReleaseSmall "-femit-bin=$Out\zig-small.exe"
Set-Content one.js 'console.log("hello")'
deno compile --quiet -o "$Out\deno.exe" one.js
bun build --compile one.js --outfile "$Out\bun.exe"
Set-Content one.d 'import std.stdio; void main() { writeln("hello"); }'
ldc2 -O one.d "-of=$Out\d.exe"
Set-Content one.pas "program one; begin writeln('hello'); end."
fpc -v0 one.pas "-o$Out\pascal.exe"
Set-Content one.hs 'main = putStrLn "hello"'
ghc -v0 -O one.hs -o "$Out\haskell.exe"

# Packers are for malware, but also for small tools that should be even smaller. UPX can't pack
# all of these.
choco install upx -y --no-progress --limit-output | Out-Null
foreach ($program in Get-ChildItem $Out -Include go-*, rust-*, mingw-release-*, vs??-static-*, nim*, zig*, d.exe, pascal.exe -Recurse) {
    upx --quiet -o "$Out\upx-$($program.Name)" $program.FullName | Out-Null
}

Set-Location ..
$count = @(Get-ChildItem $Out).Count
"Built $count programs"
if ($count -lt 450) { throw 'That is not enough. Does a compiler not work anymore?' }
exit 0
