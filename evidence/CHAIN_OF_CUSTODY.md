# Chain of custody

A chain of custody records where evidence came from and proves that it has not changed since. Anyone can repeat the checks below.

| Item | SSH.tar.gz (as downloaded) | SSH.log (unpacked) |
|---|---|---|
| Source | [Zenodo record 8196385](https://zenodo.org/records/8196385), Loghub dataset | Taken from SSH.tar.gz |
| Collected | 22 December 2026, 22:19:35 IST | 22 December 2026 |
| Size | 4,596,666 bytes | 73,417,506 bytes, 655,147 lines |
| MD5 | `a44e40b4348697dabf2bba56885e0a38` (matches the value published by Zenodo) | |
| SHA-256 | `296610a35773f58b7c295e5407fc5ccdf48beb3c544fc14a6309addf904a2712` | `89eee9e36c182722f9fadc6e5617a4818ffc66109e7e222b8f9e8b78fc3aa2f3` |
| Protection | Set to read-only after download | Set to read-only after unpacking |

## How the evidence was handled

1. The archive was downloaded once, and its MD5 checksum was compared with the one published by Zenodo.
2. The contents were listed before unpacking. The archive holds one file, `SSH.log`.
3. Both files were made read-only. Every tool in this project opens the log for reading only.
4. Dry test T09 recalculates both fingerprints each time it runs, so any change to the evidence makes the test fail.

## Check it yourself

```bash
shasum -a 256 evidence/raw/SSH.log
```

## What this does not cover

This record starts at the download. The dataset's authors say its logs are published without changes "wherever possible", but what happened to this log before publication cannot be checked from here.

The published dataset lists 655,146 lines. This project counts 655,147, because the last line has no line ending and common tools such as `wc -l` leave it out.
