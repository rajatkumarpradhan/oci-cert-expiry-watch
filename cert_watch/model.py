"""Load and validate a simulated certificate inventory.

Shape: {"today": "YYYY-MM-DD", "certs": [...]}. `today` is explicit so the
audit is reproducible; a real export would use the fetch time.
Each cert: name, not_after (YYYY-MM-DD), attached_to (list of listener/LB
names), renews_automatically (bool).
"""
import json
from datetime import date


class ModelError(ValueError):
    pass


def _date(raw, what):
    if not isinstance(raw, str):
        raise ModelError("%s must be a YYYY-MM-DD string" % what)
    try:
        return date.fromisoformat(raw)
    except ValueError:
        raise ModelError("%s is not a valid YYYY-MM-DD date: %r" % (what, raw))


def _cert(raw, idx):
    if not isinstance(raw, dict):
        raise ModelError("cert %d is not an object" % idx)
    for field in ("name", "not_after", "attached_to"):
        if field not in raw:
            raise ModelError("cert %d missing field %r" % (idx, field))
    if not isinstance(raw["attached_to"], list):
        raise ModelError("cert '%s' attached_to must be a list"
                         % raw.get("name", idx))
    renews = raw.get("renews_automatically", False)
    if not isinstance(renews, bool):
        raise ModelError("cert '%s' renews_automatically must be a boolean"
                         % raw.get("name", idx))
    return {
        "name": str(raw["name"]),
        "not_after": _date(raw["not_after"], "cert '%s' not_after"
                           % raw.get("name", idx)),
        "attached_to": [str(a) for a in raw["attached_to"]],
        "renews_automatically": renews,
    }


def load(path):
    try:
        with open(path) as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        raise ModelError("missing file: %s" % path)
    except json.JSONDecodeError as exc:
        raise ModelError("bad JSON in %s: %s" % (path, exc))
    if not isinstance(doc, dict) or not isinstance(doc.get("certs"), list):
        raise ModelError("export needs a 'certs' list")
    today = _date(doc.get("today"), "'today'")
    return {"today": today,
            "certs": [_cert(c, i) for i, c in enumerate(doc["certs"])]}
