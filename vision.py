#!/usr/bin/env python3
"""Entrypoint for V.I.S.I.O.N. CLI & MCP Server."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from vision.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
