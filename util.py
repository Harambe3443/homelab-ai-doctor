"""Small shared helpers: reading settings and saving JSON files safely."""
import json
import os


def env_str(name, default=""):
    v = os.environ.get(name)
    return default if v is None or v == "" else v


def env_int(name, default):
    try:
        return int(env_str(name, str(default)))
    except ValueError:
        return default


def env_float(name, default):
    try:
        return float(env_str(name, str(default)))
    except ValueError:
        return default


def env_bool(name, default):
    v = os.environ.get(name)
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def read_json(path, default=None):
    """Load a JSON file, or return default if it's missing or broken."""
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def atomic_write_json(path, obj, indent=None):
    """Write JSON so a crash mid-write never leaves a half-written file."""
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=indent)
    os.replace(tmp, path)
