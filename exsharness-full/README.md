# EXS-Harness Full V3.5

[Camera selection, commands and input formats](CAMERAS.md) · [Feature overview](../README.md) · [Validation](../VALIDATION.md)

Run from the repository root with Python 3.11 or newer.

~~~sh
python -m pip install -r exsharness-full/requirements.txt
python -B exsharness-full/exs_cli.py verify
python -B exsharness-full/exs_cli.py profiles
python -B exsharness-full/exs_cli.py --help
~~~

Use a matching camera package or the custom camera option. The source manifest covers this directory and excludes its own JSON file and Python bytecode caches.
