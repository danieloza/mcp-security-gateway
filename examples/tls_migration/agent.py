"""Interchangeable sources of bounded tool choices."""

import json
import os
import subprocess
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Queue
from threading import Thread

from .tickets import CHOICES

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class DecisionSource:
    label: str
    supports_free_text: bool
    choose: Callable[[str, tuple[str, ...], str | None], str]


def scripted_choice(_ticket, keys, selected):
    if selected not in keys:
        raise ValueError("Scripted runs need a predefined action.")
    return selected


SCRIPTED = DecisionSource("Scripted requests", False, scripted_choice)


@contextmanager
def local_model(python, model_dir):
    env = {**os.environ, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "USE_TF": "0", "USE_TORCH": "1"}
    with subprocess.Popen(
        [python, "-X", "utf8", HERE / "model_worker.py", model_dir],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", env=env,
    ) as worker:
        answers = Queue()

        def read_answers():
            for answer in worker.stdout:
                answers.put(answer)
            answers.put(None)

        reader = Thread(target=read_answers, daemon=True)
        reader.start()

        def choose(ticket, keys, _scripted):
            if worker.poll() is not None:
                raise RuntimeError("The local model process has stopped.")
            options = [CHOICES[key][0] for key in keys]
            worker.stdin.write(json.dumps({"ticket": ticket, "options": options}) + "\n")
            worker.stdin.flush()
            try:
                line = answers.get(timeout=45)
            except Empty as exc:
                worker.kill()
                raise RuntimeError("The local model timed out.") from exc
            if line is None:
                raise RuntimeError("The local model exited before answering.")
            choice = json.loads(line)["choice"]
            if type(choice) is not int or choice not in range(len(keys)):
                raise ValueError("Invalid model choice.")
            return keys[choice]

        try:
            yield DecisionSource("FLAN-T5 local", True, choose)
        finally:
            worker.stdin.close()
            try:
                worker.wait(timeout=3)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
            reader.join(timeout=3)
