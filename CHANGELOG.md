# Changes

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
