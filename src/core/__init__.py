"""
src.core package initializer (robust)

This file attempts to import commonly used core submodules and exposes
only the ones that successfully import. This avoids ImportError at package
import time if a module is missing during development.

Loaded modules are available as:
  from src.core import headers, tls, traversal, sqli, xss, cookies, cors, dir_bruteforce, scanner

If you add new modules under src/core, add their names to DEFAULT_MODULES below.
"""
import importlib
import logging

logger = logging.getLogger(__name__)

# List of expected core submodules (add new modules here)
DEFAULT_MODULES = [
    "headers",
    "tls",
    "traversal",
    "sqli",
    "xss",
    "cookies",
    "cors",
    "dir_bruteforce",
    "scanner",
]

_loaded = []
for _m in DEFAULT_MODULES:
    try:
        # import as a submodule of this package (e.g. src.core.headers)
        mod = importlib.import_module(f"{__package__}.{_m}")
        globals()[_m] = mod
        _loaded.append(_m)
    except Exception as e:
        # Don't raise  just log so missing modules won't break imports
        logger.debug("src.core: failed to import %s: %s", _m, e)

# Public API exports  only include modules successfully loaded
__all__ = _loaded
