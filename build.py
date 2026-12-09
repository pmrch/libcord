# --- encoding: utf-8 ---
# Yes, I absolutely hate using Python, and no I have no better way :)

import os
import sys
import shutil
import pathlib
import argparse
import threading
import subprocess

from concurrent.futures import ProcessPoolExecutor, as_completed
from typing import Optional, Callable

DEFINE_FLAGS: list[str] = ["-D_POSIX_C_SOURCE=200809L" , "-DLOG_LEVEL=0"]
BASE_FLAGS_UNIX: list[str] = ["-Iinclude", "-Iinternal", "-xc"]
BASE_FLAGS_MSVC: list[str] = ["/Iinclude", "/Iinternal"]

OPT_FLAGS_UNIX: list[str] = ["-O3", "-march=native", "-std=c99", "-flto", "-DNDEBUG"]
OPT_FLAGS_MSVC: list[str] = ["/O2", "/arch:AVX2", "/std:c17"]

DEBUG_FLAGS_UNIX: list[str] = ["-O1", "-g", "-fsanitize=address,undefined,leak", "-fno-omit-frame-pointer"]
DEBUG_FLAGS_MSVC: list[str] = ["/Od"]

STRICTNESS_FLAGS_MSVC: list[str] = ["/W4 /Wall"]
STRICTNESS_FLAGS_UNIX: list[str] = ["-Weverything", "-Wall", "-Wno-padded", "-Wno-declaration-after-statement", "-Wno-unsafe-buffer-usage"]

COMPILER_MSVC: list[str] = ["clang-cl.exe", "cl.exe"]
COMPILER_UNIX: list[str] = ["clang", "gcc", "cc"]

DIRS: list[pathlib.Path] = ["tls", "net", "crypto", "utils"]
OUTDIR: pathlib.Path = pathlib.Path("build")

def get_host_os() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "macos"
    return sys.platform

def _can_run(cmd: str) -> bool:
    if shutil.which(cmd) is None:
        return False
    try:
        result = subprocess.run(
            [cmd, "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return result.returncode == 0
    except OSError:
        return False

def _compile_file( source_path: pathlib.Path, out_parent: pathlib.Path, current_os: str, join_args: Callable[[str, str], list[str]]) -> str:
    suffix = ".o" if current_os != "windows" else ".obj"
    out_filename = source_path.with_suffix(suffix).name
    out_final = out_parent.joinpath(source_path.parent.name, out_filename)

    args = join_args(str(source_path.resolve()), str(out_final.resolve()))
    cmd_line = " ".join(args)
    subprocess.run(args, check=True)
    return cmd_line

def get_compiler(cc: Optional[str], os: str) -> str:
    if cc is not None:
        if _can_run(cc):
            return cc
        print(f"Failed to run desired compiler: {cc}")

    candidates = COMPILER_MSVC if os.lower() == "windows" else COMPILER_UNIX
    for os_cc in candidates:
        if _can_run(os_cc):
            return os_cc

    raise RuntimeError(f"No working compiler found for os={os!r}")

class Builder:
    def __init__(self, release: bool = True, system: Optional[str] = None, cc: Optional[str] = None) -> None:
        self.current_os: str = system.strip().lower() if system is not None else get_host_os().strip()
        self.file_list: list[pathlib.Path] = [file for d in DIRS for file in pathlib.Path(d).glob("*.c") if file.is_file()]

        self.release_build: bool = release
        self.compiler: str = get_compiler(cc, self.current_os)

    def exlude_foreign(self) -> None:
        if self.current_os == "linux":
            self.file_list = [f.absolute() for f in self.file_list if "win" not in f.name.strip().lower() and "msvc" not in f.name.strip().lower()]
        elif self.current_os == "windows":
            self.file_list = [f.absolute() for f in self.file_list if "posix" not in f.name.strip().lower() and "unix" not in f.name.strip().lower()]

    def join_args(self, input: pathlib.Path, output: pathlib.Path) -> list[str]:
        args: list[str] = [self.compiler]
        args.extend(DEFINE_FLAGS)
    
        if self.current_os == "linux":
            args.extend(BASE_FLAGS_UNIX)
        
            if self.release_build:
                args.extend(OPT_FLAGS_UNIX)
            else:
                args.extend(DEBUG_FLAGS_UNIX)

            args.extend(STRICTNESS_FLAGS_UNIX)
            args.append("-c")
        elif self.current_os == "windows":
            args.extend(BASE_FLAGS_MSVC)
        
            if self.release_build:
                args.extend(OPT_FLAGS_MSVC)
            else:
                args.extend(DEBUG_FLAGS_MSVC)

            args.extend(STRICTNESS_FLAGS_MSVC)
            args.append("/c")

        args.append(input)
        if self.current_os == "linux":
            args.append("-o")
        elif self.current_os == "windows":
            args.append("/o")
        args.append(output)

        return args

    def compile(self) -> None:
        if not self.file_list:
            return

        out_parent = pathlib.Path("build").resolve()
        suffix = ".o" if self.current_os != "windows" else ".obj"

        # Create target directories up front before spawning workers
        for p in self.file_list:
            out_filename = p.with_suffix(suffix).name
            out_final = out_parent.joinpath(p.parent.name, out_filename)
            out_final.parent.mkdir(parents=True, exist_ok=True)

        with ProcessPoolExecutor() as executor:
            futures = {
                executor.submit(
                    _compile_file,
                    p,
                    out_parent,
                    self.current_os,
                    self.join_args,
                ): p
                for p in self.file_list
            }

            for future in as_completed(futures):
                source_path = futures[future]
                cmd_line = future.result()  # Re-raises CalledProcessError if a compile fails
                print(cmd_line)



def get_args() -> argparse.Namespace:
    parser: argparse.ArgumentParser = argparse.ArgumentParser(
        prog="UniversalBuilder",
        description="Builds the project just like GNU Make would",
    )

    parser.add_argument("target")
    parser.add_argument('-c', '--config')
    parser.add_argument('-p', '--platform')
    parser.add_argument('-C', '--compiler')

    return parser.parse_args()

def main() -> None:
    args: argparse.Namespace = get_args()
    builder: Builder = Builder()

    builder.exlude_foreign()
    builder.compile()

if __name__ == "__main__":
    main()