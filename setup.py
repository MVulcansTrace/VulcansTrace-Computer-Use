"""Build the Linux display custody and worker evidence guards.

Everything else is declared in ``pyproject.toml``.

The guards are plain C libraries with no Python API; their consumers load
them with ctypes. They are built for a platform, not for an interpreter:
the names have a plain ``.so`` suffix, and a wheel that contains them is tagged
``py3-none-<platform>`` and installs on every supported Python there.
Nothing is compiled off Linux, where the wheel stays pure.

A source checkout gets the libraries next to their source with

    python setup.py build_ext --inplace

(an editable install runs the same step).
"""

import os
import sys

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext

from setuptools.command.bdist_wheel import bdist_wheel


class build_plain_library(build_ext):
    """``build_ext`` without the interpreter's extension suffix."""

    def get_ext_filename(self, fullname):
        return os.path.join(*fullname.split(".")) + ".so"


class platform_wheel(bdist_wheel):
    """``bdist_wheel`` that tags a wheel with a compiled member for its
    platform only."""

    def get_tag(self):
        python, abi, platform = super().get_tag()
        if self.root_is_pure:
            return python, abi, platform
        return "py3", "none", platform


custody = Extension(
    "src.backends.linux._xdisplay_custody",
    sources=["src/backends/linux/_xdisplay_custody.c"],
    # ``-g0``: the interpreter's own flags ask for debug information, which
    # records the build directory and makes two builds of one source differ.
    extra_compile_args=["-std=c11", "-g0"],
)

evidence_guard = Extension(
    "src.workers._evidence_guard",
    sources=["src/workers/_evidence_guard.c"],
    extra_compile_args=["-std=c11", "-g0", "-pthread"],
    extra_link_args=["-pthread"],
)

setup(
    ext_modules=[custody, evidence_guard] if sys.platform.startswith("linux") else [],
    cmdclass={"build_ext": build_plain_library, "bdist_wheel": platform_wheel},
)
