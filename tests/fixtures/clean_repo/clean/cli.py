"""Fixture CLI that handles malformed input without a traceback."""
import argparse
import json
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(prog="clean-cli")
    parser.add_argument("input", nargs="?")
    args = parser.parse_args(argv)
    if args.input and args.input.endswith(".json"):
        try:
            with open(args.input, encoding="utf-8") as handle:
                data = json.loads(handle.read())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"clean-cli: invalid input: {type(exc).__name__}", file=sys.stderr)
            return 2
        print(data)
    else:
        print("clean-cli ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
