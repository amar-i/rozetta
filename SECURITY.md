# Security

Rozetta opens files that may be hostile and lets an AI model choose which tools to use on them. So it assumes two things can go wrong: the file can attack the tools, and text inside the file can try to give orders to the model.

## Report a problem

Please use **Security > Report a vulnerability** on the GitHub page. If that button is missing, open an issue that only asks for a private contact, with no details. Do not attach live malware. A hash and the steps to repeat it are enough.

Only the latest release gets fixes. **Do not use version 1.0.0.** Its local server accepted requests from any website open in the browser, and its scripts ran with the user's full access, including API keys.

## What protects you

| Risk | Protection |
|---|---|
| The model is tricked by text inside a file | Running the file and using the network are both off by default. Code checks this on every call, and the model cannot change it. |
| A script or tool reads your files | Every external tool and every script runs in an operating system sandbox: `sandbox-exec` on macOS, `bubblewrap` on Linux. It cannot read your personal files and can write only to a temporary folder. |
| A hostile file attacks a parser | LIEF, YARA, pefile, Capstone and Unicorn run in the same sandbox, in a separate process with no keys and no network. |
| A script steals an API key | Subprocesses get a new, minimal environment with no keys in it. |
| The original file is changed | Tools work on a private copy. |
| A website talks to the local server | The server listens on `127.0.0.1` only, on a random port. Every request needs a random token made at each launch. Requests with a website's origin or a wrong host name are refused. |
| An archive escapes its folder or fills the disk | Links, special files and unsafe paths are skipped. File count, total size and compression ratio are limited. |
| A tool hangs, prints forever or uses up the computer | Limits on time, output, memory, disk space and number of processes. When a tool ends, everything it started is stopped. |

If no sandbox is available, the tool returns an error. It never runs without one.

The tests in `tests/test_security.py` and `tests/test_hostile_file.py` check these protections and run on macOS and Linux. One test uses a scripted model that obeys every order hidden in a file.

## What it does not protect against

- **The model can still be fooled about its answer.** The limits stop dangerous actions, not wrong conclusions. A file can try to make the AI call it harmless. Check the tool results.
- **Archives are unpacked in the main process**, with Python's own zip and tar code and strict limits.
- **The sandbox shares your kernel.** It is not a virtual machine. For real malware, use a disposable virtual machine.
- **Some limits are checked a few times a second**: disk space, and on macOS also memory and processes. A very fast program can go over for a moment before it is stopped. On Linux the memory limit is per process.
- **On macOS, a process that detaches itself and hides its traces** could outlive its tool. It would stay inside the sandbox. On Linux with `bubblewrap`, the system closes everything at once.
- **The sandbox can read Rozetta's own program files** and the system's programs and libraries. These hold no personal data.
- **The network switch is all or nothing.** When on, tools can also reach other services on your computer and local network.
- **"Run target" is about the file itself.** With it off, a Python script can still read the file's bytes and imitate what they do.
- **Saved data is not encrypted.** Keys, chats and uploaded files are in `~/.rozetta`, readable by your user account only.
- **What the tools read is sent to the AI provider you chose.** Do not open files you are not allowed to share with it.
- `sandbox-exec` is an old macOS tool that Apple marks as deprecated. It still works on current macOS.
