#!/usr/bin/env python3
"""Shortcut kept so the old command still works. The web UI is meraki_web.py."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from meraki_web import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
