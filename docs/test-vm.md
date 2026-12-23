# Test VM

A test VM is a separate Windows 11 that runs in a window. Later stages work with real malware and turn off Windows protections. That happens only in the VM, never on your own PC.

## Create it

1. Choose a VM program. Hyper-V is built into Windows 11 Pro. On Windows 11 Home, use VirtualBox, which is free.
2. Download the Windows 11 ISO from [Microsoft's download page](https://www.microsoft.com/software-download/windows11).
3. Create a VM with at least 2 processors, 8 GB of memory, a 64 GB disk and a virtual TPM. Windows 11 needs the TPM. In Hyper-V, choose Generation 2 and turn on the TPM under Security.
4. Install Windows and all updates. Don't sign in with the Microsoft account you normally use.
5. Shut the VM down and take a snapshot called `clean`. Hyper-V calls this a checkpoint.

## Check it

1. On GitHub, open the newest run under **Actions** and download `ice` under **Artifacts**.
2. Copy the folder into the VM and run `ice.exe hash C:\Windows\explorer.exe`. It doesn't need an installer.
3. Go back to the `clean` snapshot. `ice.exe` should be gone.

If Windows blocks `ice.exe` because it isn't signed yet, turn off Smart App Control in the VM: **Windows Security > App & browser control > Smart App Control settings**. Then take the snapshot again.

## Before a real malware sample goes in

Not needed until stage 1 works with the harmless EICAR test file.

- [ ] The VM's network adapter is disconnected
- [ ] Shared folders, shared clipboard and drag and drop are off
- [ ] Defender skips only the one test folder, and only in the VM
- [ ] A clean snapshot exists to go back to afterwards
