"""CLI entrypoint for `python -m aegiswol_webui`."""

from __future__ import annotations

import sys

from aegiswol_webui.cli import main

if __name__ == "__main__":
    sys.exit(main())
