# EXS-Harness V1.5

[Camera selection, commands and input formats](CAMERAS.md) · [Feature overview](../README.md) · [Validation](../VALIDATION.md)

Run from the repository root with Python 3.11 or newer.

~~~sh
python -m pip install -r exsharness/requirements.txt
python -B exsharness/exs_cli.py verify
python -B exsharness/exs_cli.py profiles
python -B exsharness/exs_cli.py --help
~~~

Use a matching camera package or the custom camera option. The source manifest covers this directory and excludes its own JSON file and Python bytecode caches.
