"""A ctypes wheel is platform-specific, but independent of the Python ABI."""
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel


class NativeDistribution(Distribution):
    def has_ext_modules(self):
        return (Path(__file__).parent / "plyfs" / "_libs").is_dir()


class CtypesWheel(bdist_wheel):
    def get_tag(self):
        python, abi, platform = super().get_tag()
        if self.distribution.has_ext_modules():
            return "py3", "none", platform
        return python, abi, platform


setup(distclass=NativeDistribution, cmdclass={"bdist_wheel": CtypesWheel})
