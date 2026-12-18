"""Check fewer questions and identical assisted reads against the original archive."""

import json

from bench import task_holdout as h


def test_paired_literal_evidence():
    folder = h.HERE / "results"
    old = json.loads((folder / "requirements.json").read_text(encoding="utf-8"))
    new = json.loads((folder / "literal_evidence.json").read_text(encoding="utf-8"))
    assert new["details"].keys() == old["details"].keys()
    assert len(new["details"]) == 48
    for case, detail in new["details"].items():
        previous = old["details"][case]
        assert set(detail["asked"]) <= set(previous["asked"])
        assert previous["extracted"].items() <= detail["extracted"].items()
        assert previous["extracted"] | previous["answers"] == detail["extracted"] | detail["answers"]
    assert sum(bool(d["asked"]) for d in new["details"].values()) == 12
    for name in ("optional", "required"):
        assert old[name]["assisted"] == new[name]["assisted"]
        for arm in h.ARMS:
            for before, after, final in zip(
                old[name]["automatic"][arm], new[name]["automatic"][arm], new[name]["assisted"][arm], strict=True
            ):
                assert before["case"] == after["case"] == final["case"]
                assert after["after"] != "wrong" and final["after"] != "wrong"
                assert after["read"] in (None, final["read"])
                assert before["read"] in (None, after["read"])
