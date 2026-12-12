import os
import tomllib
from pathlib import Path

PYPROJECT = Path("pyproject.toml")
PLACEHOLDER = ".dev0+git"


def main():
    text = PYPROJECT.read_text(encoding="utf-8")
    current = tomllib.loads(text)["project"]["version"]

    if not current.endswith(PLACEHOLDER):
        raise SystemExit(f"Expected a {PLACEHOLDER} version, found {current}")

    base = current.removesuffix(PLACEHOLDER)

    if os.environ["GITHUB_REF_TYPE"] == "tag":
        tag = os.environ["GITHUB_REF_NAME"]
        if tag != f"v{base}":
            raise SystemExit(f"Tag {tag} does not match pyproject.toml version {base}")
        new = base
    else:
        new = f"{base}.dev{os.environ['GITHUB_RUN_NUMBER']}"

    old_line = f'version = "{current}"\n'
    if text.count(old_line) != 1:
        raise SystemExit(f"Expected exactly one line: {old_line}")

    PYPROJECT.write_text(
        text.replace(old_line, f'version = "{new}"\n'), encoding="utf-8", newline="\n"
    )

    written = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["version"]
    if written != new:
        raise SystemExit(f"Expected version {new} in pyproject.toml, found {written}")

    print(new)


if __name__ == "__main__":
    main()
