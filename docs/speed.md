# Speed

`ice scan` used to check one file at a time. Now it checks one file per processor core at the same time. With two cores, that halves the time ICE itself needs. How much a whole scan gains depends on the disk.

## Measurements

`C:\Windows\SysWOW64` with 5,058 files (1.2 GB), on GitHub's Windows machines with 2 cores, 22 December 2026:

| Threads | From disk | From memory |
| --- | --- | --- |
| 1, as before | 39.3 s | 1.2 s |
| 2, one per core | 68.0 s | 0.6 s |
| 8 | 26.4 s | 0.8 s |
| 32 | 37.8 s | 0.8 s |

**From memory**, only ICE's own work counts. Two threads are twice as fast as one, and more threads than cores don't help. That's why ICE uses one thread per core.

**From disk**, these numbers say little. Every row ran on another machine, and GitHub's disks differ more than the threads do. A PC with its own SSD can give a very different result.

## Measure it on your own PC

The first scan brings the files into memory. Compare the second and the third:

```powershell
.\ice.exe scan C:\Windows\SysWOW64
.\ice.exe scan C:\Windows\SysWOW64 --threads 1
.\ice.exe scan C:\Windows\SysWOW64
```
