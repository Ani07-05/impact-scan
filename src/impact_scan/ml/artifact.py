"""Model persistence with skops (no pickle) and a model card.

Loading refuses any type outside sklearn/numpy/scipy, so a tampered model file
cannot execute arbitrary code (https://arxiv.org/html/2509.06703v3).
"""

from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

from .model import RiskModel

ALLOWED_PREFIXES = ("sklearn.", "numpy.", "scipy.")
MODEL_FILE = "model.skops"
CARD_FILE = "model_card.json"


class UntrustedModelError(RuntimeError):
    pass


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save(model: RiskModel, directory: Path, card: Dict[str, Any]) -> Path:
    import numpy
    import sklearn
    import skops.io as sio

    directory.mkdir(parents=True, exist_ok=True)
    sio.dump(model.state, directory / MODEL_FILE)
    full_card = {
        **card,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_sha256": file_sha256(directory / MODEL_FILE),
        "environment": {
            "python": platform.python_version(), "scikit-learn": sklearn.__version__, "numpy": numpy.__version__,
        },
    }
    (directory / CARD_FILE).write_text(json.dumps(full_card, indent=2, sort_keys=True))
    return directory


def load(directory: Path) -> Tuple[RiskModel, Dict[str, Any]]:
    import skops.io as sio

    path = directory / MODEL_FILE
    card = json.loads((directory / CARD_FILE).read_text())
    if card.get("model_sha256") != file_sha256(path):
        raise UntrustedModelError(f"{path} does not match the hash in {CARD_FILE}")
    untrusted = sio.get_untrusted_types(file=path)
    foreign = [t for t in untrusted if not t.startswith(ALLOWED_PREFIXES)]
    if foreign:
        raise UntrustedModelError(f"model references non-ML types: {foreign}")
    return RiskModel.from_state(sio.load(path, trusted=untrusted)), card
