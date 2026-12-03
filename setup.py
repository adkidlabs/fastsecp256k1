"""Build hooks: compile the C library with `make`, tag the wheel as platform-specific.

All project metadata lives in pyproject.toml (PEP 621). This file only exists so:

1. `build_py` compiles libfastk1 (dylib/so) from the bundled C sources before
   packaging — users never need a pre-built library; the wheel carries the compiled one.
2. `bdist_wheel` tags the wheel as platform-specific. The compiled library is shipped
   as package_data (cffi ABI mode, dlopen'd at runtime), which setuptools would
   otherwise tag `py3-none-any` (pure) — and cibuildwheel/PyPI reject a compiled
   library inside a pure wheel.
"""

import os
import platform
import shutil
import subprocess

from setuptools import Extension, setup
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


cmdclass = {"build_py": BuildPyCommand}

try:  # setuptools >= 70.1 ships bdist_wheel itself
    from setuptools.command.bdist_wheel import bdist_wheel
except ImportError:  # older toolchains: it comes from the wheel package
    from wheel.bdist_wheel import bdist_wheel


class BDistWheelCommand(bdist_wheel):
    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False


cmdclass["bdist_wheel"] = BDistWheelCommand

# A tiny real extension marks the distribution as "has binary extensions", so
# every wheel file (including package_data) is placed under platlib with
# Root-Is-Purelib: false — required by auditwheel/PyPI for wheels that carry a
# compiled library.
setup(
    cmdclass=cmdclass,
    ext_modules=[
        Extension(
            "fastk1._fastk1_binary_marker",
            sources=["src/binary_marker.c"],
            extra_compile_args=["-O1"],
        )
    ],
)
