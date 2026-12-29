import hashlib
import sys
from pathlib import Path


def program_hash():
    """SHA-256 of the program: the .exe when it is built with PyInstaller, or the main .py file."""
    path = sys.executable if getattr(sys, "frozen", False) else sys.modules["__main__"].__file__
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
