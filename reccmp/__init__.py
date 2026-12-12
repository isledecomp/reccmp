from importlib.metadata import PackageNotFoundError, version

try:
    VERSION = version("reccmp")
except PackageNotFoundError:
    VERSION = "0.0.0+unknown"
