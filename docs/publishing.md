# Deploying to PyPI

https://pypi.org/project/reccmp/

## Version number management
The version in `pyproject.toml` should always use the format `x.y.z.dev0+git`, where `x.y.z` is the version in [PEP 440](https://peps.python.org/pep-0440/) `major.minor.micro` format.

PyPI rejects the `+git` suffix on the version number. This is by design. The `Publish` workflow runs `stamp_version.py` to modify the version before building. The result is either:
1. `x.y.z.devN` for pre-release builds, where `N` is the unique GitHub run number.
2. `x.y.z` for release builds.

The version in the file should be set to the next intended release build. For example: after publishing release `x.y.z`, update the `pyproject.toml` version to `x.y.[z+1].dev0+git`.

## Pre-Release
1. Run the `Publish` workflow from the `master` branch. Enable the "Upload" option before running.
2. Approve the deployment to publish on PyPI.

## Release
1. Tag the commit with `git tag (version) (hash)`, where `version` uses the format `vx.y.z`. The tag must match the `x.y.z` version in `pyproject.toml`.
2. Push the single tag with `git push upstream (version)` where `version` is the tag from step 1.
3. Approve the deployment to publish on PyPI.

## Docs
[`docs/intro.md`](intro.md) is used as the splash page on PyPI. It is a reduced version of [`README.md`](../README.md).
