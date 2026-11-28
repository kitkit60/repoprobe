"""Safe implementation patterns used as a clean-fixture baseline."""
import json
import logging
import os
import subprocess

import requests

LOGGER = logging.getLogger(__name__)


def run_git_status():
    return subprocess.run(["git", "status", "--short"], check=True,
                          capture_output=True, text=True, timeout=10)


def fetch(url):
    response = requests.get(url, timeout=10)
    response.raise_for_status()
    return response.json()


def load_json(raw):
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        LOGGER.warning("invalid JSON input: %s", exc)
        return None


def configured_token():
    return os.environ.get("CLEAN_API_KEY")
