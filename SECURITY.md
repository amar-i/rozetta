# Security

Rozetta opens files that may be hostile and lets an AI model choose which tools to use on them. So it assumes two things can go wrong: the file can attack the tools, and text inside the file can try to give orders to the model.

## Report a problem

Please use **Security > Report a vulnerability** on the GitHub page. If that button is missing, open an issue that only asks for a private contact, with no details. Do not attach live malware. A hash and the steps to repeat it are enough.

Only the latest release gets fixes. **Do not use version 1.0.0.** Its local server accepted requests from any website open in the browser, and its scripts ran with the user's full access, including API keys.

## What protects you

| Risk | Protection |
|---|---|
| The model is tricked by text inside a file | Running the file and using the network are both off by default. Code checks this on every call, and the model cannot change it. |
| A script or tool reads your files | Every external tool and every script runs in an operating system sandbox: `sandbox-exec` on macOS, `bubblewrap` on Linux. It cannot read your home folder and can write only to a temporary folder. |
| A script steals an API key | Subprocesses get a new, minimal environment with no keys in it. |
| The original file is changed | Tools work on a private copy. |
| A website talks to the local server | The server listens on `127.0.0.1` only, on a random port. Every request needs a random token made at each launch. Requests with a website's origin or a wrong host name are refused. |
| An archive escapes its folder or fills the disk | Links, special files and unsafe paths are skipped. File count, total size and compression ratio are limited. |
| A tool hangs or prints forever | Time and output limits. |

If no sandbox is available, the tool returns an error. It never runs without one.

The tests in `tests/test_security.py` check these protections and run on macOS and Linux.

## What it does not protect against

- **Some parsers run in the main process.** LIEF, YARA, pefile, Capstone and Unicorn read the file directly. A bug in one of them could be used by a hostile file.
- **The sandbox shares your kernel.** It is not a virtual machine. For real malware, use a disposable virtual machine.
- **There are no memory or disk limits** on sandboxed tools.
- **A process that detaches itself** may outlive its time limit. It stays inside the sandbox.
- **The network switch is all or nothing.** When on, tools can also reach other services on your computer and local network.
- **"Run target" is about the file itself.** With it off, a Python script can still read the file's bytes and imitate what they do.
- **Saved data is not encrypted.** Keys, chats and uploaded files are in `~/.rozetta`, readable by your user account only.
- **What the tools read is sent to the AI provider you chose.** Do not open files you are not allowed to share with it.
- `sandbox-exec` is an old macOS tool that Apple marks as deprecated. It still works on current macOS.
