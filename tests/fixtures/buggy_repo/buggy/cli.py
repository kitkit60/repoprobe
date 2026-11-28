"""Fixture CLI that crashes on malformed JSON input."""
import argparse
import json
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(prog="buggy-cli")
    parser.add_argument("input", nargs="?")
    args = parser.parse_args(argv)
    if args.input and args.input.endswith(".json"):
        with open(args.input, encoding="utf-8") as handle:
            data = json.loads(handle.read())
        print(data)
    else:
        print("buggy-cli ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
