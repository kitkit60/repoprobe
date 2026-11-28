# Buggy fixture

This repository is intentionally unsafe for testing repoprobe. All credentials are fake.

## Usage

```sh
python --version
python -m buggy.cli --help
```

The following documented flag does not exist and must fail:

```sh
python --definitely-not-a-flag
```

The following installer is intentionally skipped by the safety policy:

```sh
pip install requests
```
