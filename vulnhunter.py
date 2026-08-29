#!/usr/bin/env python3
"""Convenience launcher so you can run `python vulnhunter.py <target>`."""
from llm_vuln_hunter.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
