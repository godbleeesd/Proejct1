"""Эксперимент. Справится ли локальный DeepSeek с тремя учебными задачами на unittest?"""

import json
import re
import subprocess
import sys
import time

SERVER = "ollama-deepseek-lab"
MODEL = "deepseek-r1:7b"
PYTHON = "python:3.12-slim"

# Условие, эталон и три независимых изменения эталона. Модель видит только условие.
TASKS = {
    "delivery": (
        "delivery(total, member) returns the shipping fee in cents. total is a nonnegative "
        "integer in cents. Shipping is free for members or for any total of at least 5000. "
        "Otherwise it costs 350. member is a boolean.",
        "def delivery(total, member):\n    return 0 if member or total >= 5000 else 350",
        [(">= 5000", "> 5000"), ("member or ", ""), ("else 350", "else 300")],
    ),
    "boxes": (
        "boxes(items, capacity) returns the minimum number of boxes needed. items is a "
        "nonnegative integer, capacity is a positive integer. An empty order needs zero "
        "boxes. A partly filled box counts as one.",
        "def boxes(items, capacity):\n    return (items + capacity - 1) // capacity",
        [(" + capacity - 1", ""), (" - 1", ""), ("return ", "return 1 if not items else ")],
    ),
    "clock": (
        "clock(hour, offset) returns the integer hour after shifting hour by offset hours "
        "on a 24-hour clock. hour is an integer from 0 to 23, offset is any integer, "
        "including negative offsets and offsets longer than one day.",
        "def clock(hour, offset):\n    return (hour + offset) % 24",
        [(" % 24", ""), ("hour + offset", "hour + abs(offset)"), ("% 24", "% 23")],
    ),
}

# Отправляется только условие учебной задачи. Ответ с рассуждениями не сохраняется.
CLIENT = """
import json, sys, urllib.request
body = sys.stdin.buffer.read()
req = urllib.request.Request("http://127.0.0.1:11434/api/generate", body,
                             {"Content-Type": "application/json"})
with urllib.request.urlopen(req, timeout=180) as r:
    data = json.load(r)
print(json.dumps({key: data.get(key) for key in (
    "response", "eval_count", "prompt_eval_count", "load_duration",
    "total_duration", "eval_duration", "done_reason"
)}))
"""

# Запускается только в отдельном контейнере без сети, томов и секретов.
RUNNER = """
import contextlib, io, json, sys, types, unittest
impl, tests = json.load(sys.stdin)
target = types.ModuleType("example")
sys.modules["example"] = target
exec(impl, vars(target))
module = types.ModuleType("test_example")
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    exec(tests, vars(module))
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromModule(module).run(result)
summary = [result.testsRun, len(result.failures), len(result.errors), len(result.skipped)]
notes = [(case.id(), error.splitlines()[-1][:150]) for case,error in result.failures + result.errors]
print(json.dumps([summary, notes]))
"""


def run_python(source, data, args, timeout):
    return json.loads(subprocess.run(
        ["docker", "run", "--rm", "-i", "--pull=never", *args, PYTHON,
         "python", "-IB", "-c", source],
        input=json.dumps(data), text=True, stdout=subprocess.PIPE, timeout=timeout, check=True,
    ).stdout)


def check(impl, tests):
    return run_python(RUNNER, [impl, tests], [
        "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--user=65534:65534", "--pids-limit=16", "--cpus=1", "--memory=128m",
        "--ulimit", "cpu=3:4",
    ], 15)


def benchmark(name, spec, impl, changes, seed):
    prompt = (
        "Write 5 to 8 distinct Python 3.12 unittest test methods for this specification. "
        "Use 'import unittest' and 'from example import " + name + "'. Test normal cases and "
        "boundaries. Do not define the function, do not call unittest.main, and use only "
        "valid inputs. Output one Python code block only.\n" + spec
    )
    started = time.monotonic()
    reply = run_python(CLIENT, {
        "model": MODEL, "prompt": prompt, "stream": False, "keep_alive": "5m",
        "options": {"seed": seed, "temperature": 0.2, "num_ctx": 4096, "num_predict": 2048},
    }, ["--network=container:" + SERVER], 210)
    answer = reply.pop("response")
    block = re.search(r"```(?:python|py)?\s*(.*?)```", answer, re.S)
    code = block.group(1) if block else answer.strip()
    print(name, json.dumps(reply), "elapsed_s", round(time.monotonic() - started, 2),
          "tokens_s", round(reply["eval_count"] * 1e9 / reply["eval_duration"], 2), flush=True)
    subprocess.run(["docker", "exec", SERVER, "ollama", "ps"], check=True)
    reference, notes = check(impl, code)
    print("reference [run, failures, errors, skipped]:", reference, flush=True)
    if notes:
        print("reference failures:", ascii(notes), flush=True)
    if not reference[0] or any(reference[1:]):
        return
    for old, new in changes:
        assert old in impl and old != new
        result, _ = check(impl.replace(old, new), code)
        detected = result[0] == reference[0] and result[1] > 0 and not any(result[2:])
        print("change", repr(old), "->", repr(new), result, "detected:", detected, flush=True)


if __name__ == "__main__":
    for seed in list(map(int, sys.argv[1:])) or [42]:
        print("seed", seed, flush=True)
        for name, task in TASKS.items():
            try:
                benchmark(name, *task, seed)
            except (subprocess.SubprocessError, ValueError) as error:
                print(name, "failed:", type(error).__name__, flush=True)
