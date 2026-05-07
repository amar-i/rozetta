<p align="center">
  <img src="assets/rozetta-icon.png" alt="rozetta icon" width="132">
</p>

<h1 align="center"><em>rozetta</em></h1>

<p align="center">
  <strong>Reverse engineering agent for macOS</strong>
  <br>
  Drop a binary, ask what you want to understand, and let the agent work through the tools.
</p>

<p align="center">
  <a href="download/rozetta-1.0.0-arm64.dmg"><strong>Download DMG</strong></a>
  ·
  <a href="CHECKSUMS.txt">SHA256</a>
</p>

<p align="center">
  <img alt="macOS" src="https://img.shields.io/badge/macOS-Apple%20Silicon-111111?style=for-the-badge&logo=apple&logoColor=white">
  <img alt="release" src="https://img.shields.io/badge/release-1.0.0-f43f5e?style=for-the-badge">
  <img alt="source" src="https://img.shields.io/badge/source-not%20included-2a2a2a?style=for-the-badge">
</p>

---

## Download

The macOS build is available here:

| Build | File | Platform |
| --- | --- | --- |
| `1.0.0` | [`rozetta-1.0.0-arm64.dmg`](download/rozetta-1.0.0-arm64.dmg) | macOS Apple Silicon |

After downloading, open the DMG and drag **rozetta** into **Applications**.

If macOS blocks the app because it is unsigned, go to:

`System Settings -> Privacy & Security -> Open Anyway`

---

## What It Is

*rozetta* is a desktop reverse engineering agent. It is built for the parts of reversing that usually make you jump between tools:

- checking file type, architecture, imports, sections, and strings
- disassembling or decompiling interesting functions
- writing quick scripts to test decoding logic
- probing simple remote services
- keeping the reasoning and tool output in one place

This repository is only for the public DMG download. It does **not** include the source code.

---

## Requirements

- macOS
- Apple Silicon Mac
- Python-backed analysis environment bundled with the app
- OpenAI or Anthropic API key, depending on the model provider you use

---

## Verify

Check the downloaded DMG against [`CHECKSUMS.txt`](CHECKSUMS.txt):

```bash
shasum -a 256 rozetta-1.0.0-arm64.dmg
```

The hash should match the value listed in the checksum file.

---

## Notes

This is an early build. It works best on mechanical reverse engineering tasks: small binaries, encoded data, basic password checks, packet/file reconstruction, and simple remote services.

For harder targets, treat the agent output like any other reversing note: useful, but still something you should verify.
