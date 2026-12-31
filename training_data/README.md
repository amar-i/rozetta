# ROZETTA Training Data

Add reverse engineering knowledge here to improve the agent's performance.

## Structure

- `reports/` - RE analysis reports, malware reports, blog posts (.md, .txt)
- `ctf_writeups/` - CTF challenge writeups (.md, .txt, .json)
- `patterns/` - Pattern definitions (.jsonl)
- `attempt_logs/` - Auto-generated solve attempt logs (JSONL)

## Adding Training Data

### CLI
```
rozetta train ingest ./training_data/reports/
rozetta train ingest ./training_data/ctf_writeups/
rozetta train ingest my_pattern.jsonl
```

### Pattern JSONL format
```json
{"type": "pattern", "name": "Pattern Name", "description": "What it is", "detection": "How to detect", "solution_approach": "How to solve", "tags": ["ctf", "xor"]}
```

### Writeup JSONL format
```json
{"type": "writeup", "title": "Challenge Name", "challenge_type": "reversing", "binary_format": "elf", "techniques_used": ["xor", "strings"], "solution_summary": "Brief explanation", "tags": ["ctf", "easy"]}
```

### Text files
Markdown and text files are auto-parsed and added as writeup entries with auto-detected tags.
