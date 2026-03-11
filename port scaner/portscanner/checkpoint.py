from __future__ import annotations

import json
import os
import tempfile
from typing import Iterable


class CheckpointStore:
    def __init__(self, path: str) -> None:
        self.path = path

    def load_state(self) -> dict[str, object]:
        if not os.path.exists(self.path):
            return {}

        with open(self.path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            return {}
        return data

    def load_completed_targets(self, *, fingerprint: str | None = None) -> set[str]:
        data = self.load_state()
        if not data:
            return set()

        if fingerprint is not None and data.get("run_fingerprint") != fingerprint:
            return set()

        raw = data.get("completed_targets", [])
        if not isinstance(raw, list):
            return set()
        return {str(item) for item in raw}

    def save_completed_targets(
        self,
        targets: Iterable[str],
        *,
        fingerprint: str | None = None,
    ) -> None:
        payload: dict[str, object] = {"completed_targets": sorted(set(targets))}
        if fingerprint is not None:
            payload["run_fingerprint"] = fingerprint
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)

        fd, tmp_path = tempfile.mkstemp(prefix=".checkpoint-", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
            os.replace(tmp_path, self.path)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
