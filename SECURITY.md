# Security

ICE looks into files that nobody can trust, so mistakes in it matter. If you find a way to attack it, please report it privately, and give me the chance to fix it before you write about it.

## How to report something

Open the tab **Security** of this repository and choose **Report a vulnerability**. Only you and I can see it there.

It helps to know:

- the output of `ice --version`, and your version of Windows
- what somebody could do with it
- how to repeat it. A small program that makes the file is better than the file itself

**Never attach real malware.** If it doesn't work without a sample, send its SHA-256.

One person makes ICE in their free time, so an answer can take a few days.

## What counts

- A file that takes over `ice-worker.exe`, or gets out of the [sandbox](docs/sandbox.md)
- A file that stops a scan, or hides other files from it
- A way to make ICE move, change or show files that it shouldn't touch
- Anything that [ICE must never do](docs/threat-model.md#what-it-must-never-do)

These are no secret, so an ordinary issue is fine:

- Malware that ICE doesn't find, or a harmless file that it reports. Send the SHA-256, not the file
- What the [threat model](docs/threat-model.md#what-it-cant-stop) already lists as something that ICE can't stop

## Which version

Only the newest [release](https://github.com/somisec/intrusion-Countermeasures-Electronics/releases) gets fixes.
