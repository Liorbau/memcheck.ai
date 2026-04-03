"""memcheck.ai — AI-powered memory leak detector for C programs."""

import os
import subprocess
import sys
import time

import requests
from dotenv import load_dotenv

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
GEMINI_URL = (
    f"https://generativelanguage.googleapis.com/v1beta/models/"
    f"{GEMINI_MODEL}:generateContent?key={GEMINI_API_KEY}"
)
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "phi3:mini")
LIB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "libmemtracker.so")


def compile_target(c_file):
    """Compile a C source file with debug symbols."""
    binary = c_file.rsplit(".", 1)[0]
    cmd = ["gcc", "-g", "-Wall", "-o", binary, c_file]
    try:
        subprocess.check_call(cmd)
    except subprocess.CalledProcessError as exc:
        print(f"Error: compilation failed: {exc}")
        sys.exit(1)
    return binary


def get_code_location(addr, binary_path):
    """Resolve offset address to source location using addr2line."""
    try:
        cmd = ["addr2line", "-e", binary_path, "-f", addr]
        result = (
            subprocess.check_output(cmd, stderr=subprocess.DEVNULL)
            .decode()
            .strip()
            .split("\n")
        )
        if "??" in result[0] or "??" in result[1]:
            return None
        return f"{result[0]} ({result[1]})"
    except (subprocess.CalledProcessError, IndexError):
        return None


def _build_prompt(leak_summaries, source_code=None):
    """Build a single prompt string from all leak findings."""
    leak_list = "\n".join(
        f"  {i+1}. {size} bytes leaked at {loc}"
        for i, (size, loc) in enumerate(leak_summaries)
    )
    prompt = (
        "The following memory leaks were detected in a C program:\n"
        f"{leak_list}\n\n"
    )
    if source_code:
        prompt += f"Source code:\n```c\n{source_code}\n```\n\n"
    prompt += (
        "For each numbered leak, provide a brief fix (max 2 sentences). "
        "Format: one line per leak as 'N. <fix>'"
    )
    return prompt


def _call_gemini(prompt):
    """Send prompt to Google Gemini API."""
    headers = {"Content-Type": "application/json"}
    payload = {"contents": [{"parts": [{"text": prompt}]}]}

    for attempt in range(3):
        response = requests.post(
            GEMINI_URL, headers=headers, json=payload, timeout=15
        )
        if response.status_code == 429 and attempt < 2:
            time.sleep(2 ** attempt)
            continue
        response.raise_for_status()
        data = response.json()
        return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    return None


def _call_ollama(prompt):
    """Send prompt to local Ollama instance."""
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
    }
    response = requests.post(
        f"{OLLAMA_URL}/api/generate", json=payload, timeout=120
    )
    response.raise_for_status()
    return response.json()["response"].strip()


def ask_ai(leak_summaries, source_code=None):
    """Get AI fix suggestions. Uses Gemini if key is set, otherwise Ollama."""
    count = len(leak_summaries)
    prompt = _build_prompt(leak_summaries, source_code)

    try:
        if GEMINI_API_KEY:
            text = _call_gemini(prompt)
        else:
            text = _call_ollama(prompt)
        if text:
            return _parse_ai_response(text, count)
    except requests.RequestException as exc:
        err_msg = str(exc)
        if GEMINI_API_KEY and GEMINI_API_KEY in err_msg:
            err_msg = err_msg.replace(GEMINI_API_KEY, "***")
        backend = "Gemini" if GEMINI_API_KEY else f"Ollama ({OLLAMA_MODEL})"
        return {i: f"{backend} unavailable: {err_msg}" for i in range(count)}

    return {i: "No suggestion" for i in range(count)}


def _parse_ai_response(text, count):
    """Parse numbered responses from Gemini into a dict keyed by index."""
    fixes = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        # Match lines like "1. Fix ..." or "1) Fix ..."
        for i in range(count):
            prefix_dot = f"{i+1}."
            prefix_paren = f"{i+1})"
            if line.startswith(prefix_dot):
                fixes[i] = line[len(prefix_dot):].strip()
            elif line.startswith(prefix_paren):
                fixes[i] = line[len(prefix_paren):].strip()
    # Fallback: if parsing failed, return full text for all
    if not fixes:
        return {i: text for i in range(count)}
    return fixes


def run_with_tracker(binary):
    """Run the binary with LD_PRELOAD memory tracking and return stderr."""
    if not os.path.isfile(LIB_PATH):
        print(f"Error: {LIB_PATH} not found. Run 'make' first.")
        sys.exit(1)

    env = os.environ.copy()
    env["LD_PRELOAD"] = LIB_PATH

    proc = subprocess.Popen(
        [os.path.abspath(binary)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stdout, stderr = proc.communicate()

    if stdout.strip():
        print(stdout)

    return stderr


def parse_leaks(stderr_output, binary):
    """Parse MEM_EVENT lines from stderr and return unfreed user allocations."""
    allocs = {}
    # Resolve the absolute path of the binary for comparison
    binary_real = os.path.realpath(binary)

    for line in stderr_output.splitlines():
        if "MEM_EVENT:" not in line:
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        action, addr = parts[1], parts[2]
        if action == "ALLOC" and len(parts) >= 6:
            size = parts[3]
            offset = parts[4]
            caller_binary = parts[5]
            # Only track allocations from the user's binary
            if os.path.realpath(caller_binary) == binary_real:
                allocs[addr] = {"size": size, "offset": offset, "binary": caller_binary}
        elif action == "FREE" and addr in allocs:
            del allocs[addr]
    return allocs


def main():
    """Entry point: compile (if needed), run, detect leaks, suggest fixes."""
    if len(sys.argv) < 2:
        print("Usage: python leak_analyzer.py <file.c | binary>")
        print("  file.c  — C source file (compiled automatically)")
        print("  binary  — pre-compiled binary with debug symbols (-g)")
        sys.exit(1)

    target = sys.argv[1]

    if target.endswith(".c"):
        if not os.path.isfile(target):
            print(f"Error: {target} not found.")
            sys.exit(1)
        print(f"Compiling {target}...")
        binary = compile_target(target)
    else:
        binary = target

    if not os.path.isfile(binary):
        print(f"Error: {binary} not found.")
        sys.exit(1)

    print(f"Running {binary} with memory tracker...\n")
    stderr_output = run_with_tracker(binary)
    leaks = parse_leaks(stderr_output, os.path.abspath(binary))

    if not leaks:
        print("No memory leaks detected!")
        return

    print(f"Found {len(leaks)} memory leak(s):")
    print("-" * 50)

    # Resolve locations
    resolved = []
    for addr, info in leaks.items():
        location = get_code_location(info["offset"], info["binary"])
        loc_display = location if location else f"offset {info['offset']}"
        resolved.append((addr, info, loc_display))

    # Read source code if analyzing a .c file
    source_code = None
    if target.endswith(".c"):
        try:
            with open(target, encoding="utf-8", errors="replace") as f:
                source_code = f.read()
        except OSError:
            pass

    # Single batched AI request
    leak_summaries = [(info["size"], loc) for _, info, loc in resolved]
    fixes = ask_ai(leak_summaries, source_code)

    for idx, (addr, info, loc_display) in enumerate(resolved):
        print(f"  Address : {addr}")
        print(f"  Size    : {info['size']} bytes")
        print(f"  Location: {loc_display}")
        print(f"  AI Fix  : {fixes.get(idx, 'No suggestion')}")
        print("-" * 50)


if __name__ == "__main__":
    main()
    