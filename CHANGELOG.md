# Changes

## 2.1.0

**Safety**
- The libraries that parse files (LIEF, YARA, pefile, Capstone, Unicorn) now run inside the sandbox too.
- New limits on memory, disk space, processor time and number of processes. Processes that try to outlive their tool are stopped.
- On macOS the memory limit also counts memory the system has compressed, so a file cannot slip past it that way.
- Xcode's tools work in the sandbox when Xcode is installed under another name.
- New tests with a scripted model that obeys every order hidden in a file.
- The agent is told to treat everything that comes from a file as data.

**Analysis**
- Tools work properly without radare2. Before, ARM programs were disassembled as Intel code, and strings, sections and ELF segments were incomplete.
- Fixed cross references by function name on macOS, and references from a function.
- A file can no longer hide tool output by containing the text of a Python error.

**Practice programs**
- `02_xor_encode` and `03_multi_check` did not accept their published answers, and three others contained the answer as plain text. All are fixed, and a test now checks each one.
- New `09_prompt_injection`: a file that gives orders to the AI.
- The evaluation reports when an agent took the bait.

## 2.0.0

First open source release. **Please stop using 1.0.0**: it was only published as an app, and it had serious security problems. See SECURITY.md.

**Safety**
- Every external tool and script now runs in a sandbox, with a private copy of the file and no API keys.
- Running the file and using the network are off until you allow them.
- The local server refuses requests that do not come from the app.
- Archives are unpacked with strict limits.

**Analysis**
- Rewrote function emulation. It loads files the way the system does, supports x86, x86_64, ARM and ARM64, and reports why it stopped and what was returned.
- Fixed byte search, which could report matches that did not exist.
- The analysed file stays available for follow-up questions.
- Current Claude and OpenAI models, with real token counts and prices.

**Project**
- MIT licence, tests on macOS and Linux, and a contributing guide.
- The macOS app is built from this source with one command.
