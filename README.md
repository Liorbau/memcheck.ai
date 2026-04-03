# memcheck.ai

AI-powered memory leak detector for C programs. Hooks `malloc`/`free` via `LD_PRELOAD`, finds unfreed memory, and uses **Gemini** or **Ollama** to suggest fixes.

## Quick Start (Docker — any OS)

```bash
docker build -t memcheck .
docker run --rm --env-file .env -v /path/to/code:/code memcheck /code/your_file.c
```

### Linux (native)

```bash
pip install -r requirements.txt
make
cp .env.example .env        # configure AI provider
python3 leak_analyzer.py your_file.c
```

## Example Output

```
Found 2 memory leak(s):
--------------------------------------------------
  Address : 0x55a1234abcd0
  Size    : 1024 bytes
  Location: forgetful_function (leaky_app.c:9)
  AI Fix  : Add free(p) before forgetful_function returns.
--------------------------------------------------
  Address : 0x55a1234abef0
  Size    : 50 bytes
  Location: main (leaky_app.c:14)
  AI Fix  : Add free(p2) before the return statement in main().
--------------------------------------------------
```

## Configuration (`.env`)

| Variable | Description | Default |
|---|---|---|
| `GEMINI_API_KEY` | Gemini API key ([get one](https://aistudio.google.com/apikey)). If unset, Ollama is used | — |
| `GEMINI_MODEL` | Gemini model | `gemini-2.0-flash` |
| `OLLAMA_URL` | Ollama endpoint | `http://localhost:11434` |
| `OLLAMA_MODEL` | Local model (`phi3:mini`, `gemma3:1b`, `llama3`, …) | `phi3:mini` |

> **Docker + Ollama:** set `OLLAMA_URL=http://host.docker.internal:11434`

## Limitations

- **Linux only** — uses `LD_PRELOAD`. Use Docker on macOS/Windows.
- Tracks `malloc`/`free` only (no `calloc`, `realloc`, `mmap`).
- Binary must be compiled with `-g` for source locations.
- Program must terminate for leaks to be reported.

## License

[MIT](LICENSE)
