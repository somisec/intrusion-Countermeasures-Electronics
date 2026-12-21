# ICE: Intrusion Countermeasures Electronics

A free, open-source antivirus for Windows 11, written in C++. The name comes from cyberpunk fiction such as Neuromancer and Cyberpunk 2077, where ICE guards computers against intruders.

**Status: stage 0.** Only the foundation is here. It can calculate the hash of a file, but it doesn't detect malware yet. Keep Microsoft Defender turned on.

## Build it

1. Install [Visual Studio](https://visualstudio.microsoft.com/) 2022 or 2026 with the **Desktop development with C++** workload. The free Community edition is enough. It includes CMake and vcpkg.

2. Open **Developer PowerShell for VS** from the Start menu, go to this folder and run:

   ```powershell
   cmake --preset windows
   cmake --build --preset windows-debug
   ctest --preset windows-debug
   ```

   The first run takes longer, because vcpkg downloads and builds the test library.

3. Try it. Both commands should print the same hash, one in lowercase and one in capitals:

   ```powershell
   .\build\windows\apps\cli\Debug\ice.exe hash C:\Windows\explorer.exe
   (Get-FileHash C:\Windows\explorer.exe).Hash
   ```

If CMake says it can't find `/scripts/buildsystems/vcpkg.cmake`, the window is a normal PowerShell and not the Developer PowerShell.

## What is where

| Folder | Contents |
| --- | --- |
| `engine` | The scan engine. It has no Windows code, so it also builds on Linux |
| `platform` | Everything that talks to Windows |
| `apps/cli` | `ice`, the command-line tool |
| `tests` | Automated tests |
| `docs` | [Threat model](docs/threat-model.md) and [test VM guide](docs/test-vm.md) |

GitHub Actions builds and tests every push. Each run keeps the finished `ice.exe` under **Artifacts**.

## Licence

GNU General Public License, version 3 or later. See [LICENSE](LICENSE).
