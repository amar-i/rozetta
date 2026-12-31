# Contributing

Bug reports, new tools, new challenges and better docs are all welcome.

## Set up

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev,all]'
.venv/bin/pytest -q
.venv/bin/ruff check .
```

The tests use invented data and never call an AI provider, so no API key is needed.

## Good first contributions

- **A challenge.** Add a folder in `challenges/` with `source.c`, `description.txt` and `solution.json`. Only your own work, no copies from a CTF.
- **A tool.** Add the function in `rozetta/tools/`, its description in `definitions.py`, its entry in `registry.py`, and a test.
- **A pattern.** Add a line to `rozetta/knowledge/data/patterns.jsonl`, in your own words.

## Rules for tools

1. Every subprocess goes through `rozetta/utils/sandbox.py`. No direct `subprocess` calls.
2. A tool that runs the target or uses the network must be gated by the policy, and have a test that proves it is blocked by default.
3. Return errors as text the agent can act on.
4. Never change the user's original file.

## Pull requests

Keep them small, one change each, and say how you tested it. If you used an AI assistant, say so and check the result yourself first.

Do not attach live malware to an issue or pull request. Share a hash instead.
