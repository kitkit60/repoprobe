"""Deliberately unsafe code patterns. All values here are fake test values."""
import os
import subprocess

import requests

API_KEY = "fake_test_key_1234567890abcdef"


def run_command(name):
    subprocess.run("echo " + name, shell=True)


def dynamic(raw):
    return eval(raw)


def load(raw):
    try:
        return raw.decode()
    except:
        pass


def fetch(url):
    return requests.get(url)


def configured_token():
    return os.environ.get("BUGGY_API_KEY")
