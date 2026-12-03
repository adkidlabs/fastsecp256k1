"""Build hook: compiles the C library with `make` before packaging.

All project metadata lives in pyproject.toml (PEP 621). This file only exists
so `build_py` can compile libfastk1 (dylib/so) from the bundled C sources —
users never need a pre-built library; the wheel carries the compiled one.
"""

import os
import platform
import shutil
import subprocess

from setuptools import setup
from setuptools.command.build_py import build_py


def build_lib():
    root = os.path.dirname(os.path.abspath(__file__))
    lib_name = "libfastk1.dylib" if platform.system() == "Darwin" else "libfastk1.so"
    subprocess.check_call(["make", lib_name], cwd=root)
    dst = os.path.join(root, "python", "fastk1", lib_name)
    src = os.path.join(root, lib_name)
    if os.path.abspath(src) != os.path.abspath(dst):
        shutil.copy2(src, dst)


class BuildPyCommand(build_py):
    def run(self):
        build_lib()
        super().run()


setup(cmdclass={"build_py": BuildPyCommand})
