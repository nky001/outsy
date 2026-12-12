"""Launcher for the prebuilt outsy binaries bundled in this wheel."""

from ._launch import run

__all__ = ["main", "main_outsyd", "main_helper"]


def main():
    run("outsy")


def main_outsyd():
    run("outsyd")


def main_helper():
    run("outsy-helper")
