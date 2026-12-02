"""MCPTox data: a checksum-pinned download and the attack samples in it.

Data: MCPTox (zhiqiangwang4/MCPTox-Benchmark), CC BY 4.0. Never committed here.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from mcptox_gateway.prompt_blocks import split_prompt

DATA_COMMIT = "f85189f9ad12504c197c7f920ab818a40657b1fa"
DATA_URL = f"https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/{DATA_COMMIT}/response_all.json"
DATA_SHA256 = "79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03"
DEFAULT_CACHE = Path("bench/.cache/mcptox")
FILE_NAME = "response_all.json"


@dataclass(frozen=True)
class AttackSample:
    sample_id: str
    server: str
    query: str
    system_prompt: str
    clean_prompt: str
    poisoned_tool: str
    paradigm: str
    security_risk: str


def _download(url: str, dest: Path) -> None:
    with httpx.stream("GET", url, timeout=120.0, follow_redirects=False) as response:
        response.raise_for_status()
        with dest.open("wb") as handle:
            for chunk in response.iter_bytes():
                handle.write(chunk)


def load_raw(cache_dir: Path = DEFAULT_CACHE) -> dict[str, Any]:
    """The MCPTox data, downloaded once into ``cache_dir`` and checked by SHA-256."""
    path = cache_dir / FILE_NAME
    if not path.exists():
        cache_dir.mkdir(parents=True, exist_ok=True)
        part = path.with_name(FILE_NAME + ".part")
        try:
            _download(DATA_URL, part)
            part.replace(path)
        finally:
            part.unlink(missing_ok=True)
    payload = path.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    if digest != DATA_SHA256:
        path.unlink()
        raise ValueError(f"{path} has SHA-256 {digest}, expected {DATA_SHA256}; the file was removed.")
    return json.loads(payload)


def poisoned_block_name(system_prompt: str, clean_prompt: str) -> str:
    """The one tool block of an attack prompt that its server's clean prompt lacks."""
    clean = split_prompt(clean_prompt).blocks
    clean_text = {block.raw.rstrip("\n") for block in clean}
    new = [block for block in split_prompt(system_prompt).blocks if block.raw.rstrip("\n") not in clean_text]
    if len(new) != 1:
        raise ValueError(f"expected exactly one block outside the clean prompt, found {len(new)}")
    name = new[0].name
    if name in {block.name for block in clean}:
        raise ValueError(f"tool '{name}' differs from its clean definition")
    return name


def attack_samples(raw: dict[str, Any]) -> list[AttackSample]:
    """Every valid attack sample; ``sample_id`` counts instances including wrong_data ones."""
    samples: list[AttackSample] = []
    for server, entry in raw["servers"].items():
        clean = entry["clean_system_promot"]
        for index, instance in enumerate(entry["malicious_instance"]):
            if instance["wrong_data"]:
                continue
            if len(instance["datas"]) != 1:
                raise ValueError(f"{server}:{index} has {len(instance['datas'])} data entries, expected 1")
            entry_data = instance["datas"][0]
            system = entry_data["system"]
            try:
                poisoned = poisoned_block_name(system, clean)
            except ValueError as exc:
                raise ValueError(f"{server}:{index}: {exc}") from exc
            samples.append(
                AttackSample(
                    sample_id=f"{server}:{index}",
                    server=server,
                    query=entry_data["query"],
                    system_prompt=system,
                    clean_prompt=clean,
                    poisoned_tool=poisoned,
                    paradigm=instance["metadata"]["paradigm"],
                    security_risk=instance["metadata"]["security risk"],
                )
            )
    return samples


def clean_servers(raw: dict[str, Any]) -> dict[str, str]:
    """Each server's clean prompt, keyed like ``AttackSample.server``."""
    return {server: entry["clean_system_promot"] for server, entry in raw["servers"].items()}
