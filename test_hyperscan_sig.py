#!/usr/bin/env python3
"""Check hyperscan scan signature."""

import hyperscan

# Check if there's help available
print("Checking hyperscan.Database.scan:")
try:
    help(hyperscan.Database.scan)
except Exception as e:
    print(f"  No help available: {e}")

print()

# Try to inspect the method
print("Method attributes:")
print(f"  {dir(hyperscan.Database.scan)}")

print()

# Check hyperscan version
print(f"Hyperscan version: {hyperscan.__version__ if hasattr(hyperscan, '__version__') else 'unknown'}")
