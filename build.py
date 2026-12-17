#!/usr/bin/env python3
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from typing import Optional
from pathlib import Path

import shutil
import subprocess
import sys
import tempfile
import os

ROOT = Path(__file__).resolve().parent
WIN = sys.platform == "win32"
EXE = ".exe" if WIN else ""

SRC_DIRS = ["crypto", "net", "tls", "utils"]
INTERNAL_DIR = "internal"
SKIP_TOKENS = {"posix", "unix", "linux"} if WIN else {"windows", "win32"}
SKIP_TESTS: set[str] = {"test_chacha20_diff"} if WIN else set()

ASAN_FLAGS = "-fsanitize=address,leak,undefined"
TARGETS = [
    "static",
    "dyn",
    "bin",
    "bin-shared",
    "run",
    "asm",
    "test",
    "test-shared",
    "tester",
    "donna",
    "clean",
    "clean-donna",
]

@dataclass(frozen=True)
class Toolchain:
    cc: str
    obj_ext: str
    asm_ext: str
    lib_path: str
    deps: str
    compile_cmd: str
    assemble_cmd: str
    archive_cmd: str
    link_cmd: str
    link_test_cmd: str
    cflags: list[str] = field(default_factory=list[str])
    asmflags: list[str] = field(default_factory=list[str])
    test_cflags: list[str] = field(default_factory=list[str])
    donna_cflags: list[str] = field(default_factory=list[str])
    shared_cmd: str | None = None
    link_dyn_cmd: str | None = None
    link_test_dyn_cmd: str | None = None


def vcpkg_paths(triplet: str = "x64-windows-static") -> tuple[Path | None, Path | None]:
    # Check manifest-mode folder first, then VCPKG_ROOT
    candidates: list[Optional[Path]] = [
        ROOT / "vcpkg_installed" / triplet,
        Path(os.environ["VCPKG_ROOT"]) / "installed" / triplet if os.environ.get("VCPKG_ROOT") else None,
        Path("C:/vcpkg/installed") / triplet,
    ]
    for base in candidates:
        if base and (base / "include" / "sodium.h").exists():
            return base / "include", base / "lib"
    return None, None

def build_toolchain(mode: str, arch: str, log_level: int) -> Toolchain:
    debug = mode == "debug"
    inc: list[str] = ["-Iinclude", f"-I{INTERNAL_DIR}"]
    defs: list[str] = ["-D_POSIX_C_SOURCE=200809L", f"-DLOG_LEVEL={log_level}"]
    strict: list[str] = ["-Weverything", "-Wno-unsafe-buffer-usage", "-Wno-declaration-after-statement", "-Wno-padded",]
    clang_cl: list[str] = [f"/clang:{x}" for x in strict]
    
    (vcpkg_inc, vcpkg_lib) = vcpkg_paths()
    vcpkg_include_flag = [f"-I{vcpkg_inc}"] if vcpkg_inc else []
    libpath = f' "/LIBPATH:{vcpkg_lib}"' if vcpkg_lib else ""

    if WIN:
        base = [
            "/nologo",
            "/clang:-std=c23",
            "/W4",
            f"/arch:{arch}",
            "-D_CRT_SECURE_NO_WARNINGS",
            *inc,
            *defs,
        ]
        opt = (
            ["/Od", "/Z7", "/MTd"]
            if debug
            else [
                "/O2",
                "/MT",
                "/clang:-O3",
                "/clang:-fomit-frame-pointer",
                "/clang:-fno-math-errno",
                "/clang:-mllvm",
                "/clang:-inline-threshold=1000",
            ]
        )
        lto = [] if debug else ["-flto"]
        link = "lld-link /nologo /SUBSYSTEM:CONSOLE" + (" /DEBUG" if debug else "") + libpath if libpath else ""

        return Toolchain(
            cc="clang-cl",
            obj_ext=".obj",
            asm_ext=".asm",
            lib_path="lib/cord.lib",
            deps="msvc",
            cflags=base + opt + lto + clang_cl,
            asmflags=base + opt,
            test_cflags=base + opt + lto + ["/Ideps/donna", "/wd4996", f"/I{vcpkg_inc}" if vcpkg_lib else "", *vcpkg_include_flag],
            donna_cflags=base + opt + lto + ["/w"],
            compile_cmd="$cc $flags /showIncludes /c $in /Fo$out",
            assemble_cmd="$cc $flags /showIncludes /c $in /FA /Fa$out /Fo$out.obj",
            archive_cmd="llvm-lib /nologo /OUT:$out $in",
            link_cmd=f"{link} $in /OUT:$out $libs",
            link_test_cmd=f"{link} $in /OUT:$out $libs",
        )

    base = ["-std=c99", *inc, *defs]
    opt = (
        ["-g", "-O0", ASAN_FLAGS, "-fno-omit-frame-pointer"]
        if debug
        else ["-O3", "-march=native", "-fstack-usage"]
    )
    
    san = [ASAN_FLAGS] if debug else []
    test_base = ["-std=c99", "-O2", "-g", "-D_POSIX_C_SOURCE=200809L", *inc, "-Ideps/donna", *san]
    san_s = " ".join(san)
    exe_s = ASAN_FLAGS if debug else "-static -s"

    return Toolchain(
        cc="clang",
        obj_ext=".o",
        asm_ext=".s",
        lib_path="lib/libcord.a",
        deps="gcc",
        cflags=base + strict + opt,
        asmflags=base + strict + opt,
        test_cflags=test_base
        + [
            "-Wall",
            "-Wno-jump-misses-init",
            "-Wno-unsafe-buffer-usage",
            "-Wno-declaration-after-statement",
            "-Wno-c++-keyword",
            "-Wno-padded",
        ],
        donna_cflags=["-std=c99", "-O2", "-w", "-D_POSIX_C_SOURCE=200809L"],
        compile_cmd="$cc $flags -MMD -MF $out.d -c $in -o $out",
        assemble_cmd="$cc $flags -MMD -MF $out.d -S -masm=intel $in -o $out",
        archive_cmd="rm -f $out && ar rcs $out $in",
        link_cmd=f"$cc $in -o $out {exe_s} $libs",
        link_test_cmd=f"$cc $in -o $out {san_s} $libs",
        shared_cmd=f"$cc -shared $in -o $out -Wl,-soname,libcord.so {san_s}",
        link_dyn_cmd=f"$cc $in -o $out '-Wl,-rpath,$$ORIGIN/../lib' {san_s}",
        link_test_dyn_cmd=f"$cc $in -o $out {san_s} $libs '-Wl,-rpath,$$ORIGIN/../../../../lib'",
    )


def is_excluded_source(path: Path) -> bool:
    rel_parts = set(path.relative_to(ROOT).parts)
    lower_name = path.name.lower()
    return bool(SKIP_TOKENS & rel_parts) or any(token in lower_name for token in SKIP_TOKENS)


def discover_sources() -> list[str]:
    found = {
        p.relative_to(ROOT).as_posix()
        for src_dir in SRC_DIRS
        for p in (ROOT / src_dir).rglob("*.c")
        if not is_excluded_source(p)
    }
    return sorted(found)


def discover_tests() -> list[str]:
    tests_dir = ROOT / "tests"
    return sorted(
        p.stem for p in tests_dir.glob("test_*.c") if p.stem not in SKIP_TESTS
    )


class NinjaBuilder:
    def __init__(self, mode: str, tc: Toolchain) -> None:
        self.mode = mode
        self.tc = tc
        self.lines: list[str] = []

    def emit_header(self) -> None:
        self.lines.extend([
            "builddir = build",
            f"cc = {self.tc.cc}",
            f"cflags = {' '.join(self.tc.cflags)}",
            f"asmflags = {' '.join(self.tc.asmflags)}",
            f"test_cflags = {' '.join(self.tc.test_cflags)}",
            f"donna_cflags = {' '.join(self.tc.donna_cflags)}",
        ])

    def emit_rule(self, name: str, command: str, flags_var: str | None = None) -> None:
        self.lines.append(f"rule {name}")
        if flags_var:
            command = command.replace("$flags", f"${flags_var}")
            self.lines.append(f"  deps = {self.tc.deps}")
            if self.tc.deps == "gcc":
                self.lines.append("  depfile = $out.d")
        self.lines.append(f"  command = {command}")

    def emit_rules(self) -> None:
        self.emit_rule("cc", self.tc.compile_cmd, "cflags")
        self.emit_rule("cc_test", self.tc.compile_cmd, "test_cflags")
        self.emit_rule("cc_donna", self.tc.compile_cmd, "donna_cflags")
        self.emit_rule("asm", self.tc.assemble_cmd, "asmflags")
        if not WIN:
            self.emit_rule("cc_pic", self.tc.compile_cmd.replace("$flags", "$flags -fPIC"), "cflags")

        self.emit_rule("archive", self.tc.archive_cmd)
        self.emit_rule("link", self.tc.link_cmd)
        self.emit_rule("link_test", self.tc.link_test_cmd)
        if self.tc.shared_cmd:
            self.emit_rule("shared", self.tc.shared_cmd)
        if self.tc.link_dyn_cmd:
            self.emit_rule("link_dyn", self.tc.link_dyn_cmd)
        if self.tc.link_test_dyn_cmd:
            self.emit_rule("link_test_dyn", self.tc.link_test_dyn_cmd)

    def build(self, output: str, rule_name: str, *inputs: str, libs: str | None = None) -> str:
        joined_inputs = " ".join(inputs)
        self.lines.append(f"build {output}: {rule_name} {joined_inputs}".rstrip())
        if libs:
            self.lines.append(f"  libs = {libs}")
        return output

    def artifact_path(self, kind: str, src: str, ext: str) -> str:
        stem = Path(src).with_suffix("").as_posix()
        return f"build/{self.mode}/{kind}/{stem}{ext}"

    def compile_obj(self, src: str, rule_name: str = "cc", kind: str = "obj") -> str:
        return self.build(self.artifact_path(kind, src, self.tc.obj_ext), rule_name, src)

    def generate(self) -> Path:
        self.emit_header()
        self.emit_rules()

        sources = discover_sources()
        lib_target = self.build(self.tc.lib_path, "archive", *[self.compile_obj(s) for s in sources])
        asm_targets = [
            self.build(self.artifact_path("asm", s, self.tc.asm_ext), "asm", s)
            for s in sources
        ]
        
        main_obj = self.compile_obj("tests/main.c")
        exe_target = self.build(f"bin/cdiscord{EXE}", "link", main_obj, lib_target)

        aliases: dict[str, list[str]] = {
            "static": [lib_target],
            "bin": [exe_target],
            "asm": asm_targets,
        }
        
        test_links: dict[str, tuple[str, str]] = {"static": ("link_test", lib_target)}
        if not WIN and self.tc.shared_cmd and self.tc.link_dyn_cmd and self.tc.link_test_dyn_cmd:
            so_target = self.build(
                "lib/libcord.so",
                "shared",
                *[self.compile_obj(s, "cc_pic", "pic") for s in sources],
            )
            bin_shared = self.build("bin/cdiscord-shared", "link_dyn", main_obj, so_target)
            aliases["dyn"] = [so_target]
            aliases["bin-shared"] = [bin_shared]
            test_links["shared"] = ("link_test_dyn", so_target)

        donna_obj = self.compile_obj("deps/donna/curve25519_donna.c", "cc_donna")
        test_names = discover_tests()
        test_objs = {name: self.compile_obj(f"tests/{name}.c", "cc_test") for name in test_names}

        for kind, (link_rule, library) in test_links.items():
            built_tests: list[str] = []
            for name in test_names:
                extra = [donna_obj] if name == "test_fe" else []
                libs = ("libsodium.lib" if WIN else "-lsodium") if name in {"test_chacha20_diff", "test_poly1305"} else None
                out_exe = f"build/{self.mode}/tests/{kind}/{name}{EXE}"
                built_tests.append(
                    self.build(out_exe, link_rule, test_objs[name], *extra, library, libs=libs)
                )
            aliases[f"tests-{kind}"] = built_tests

        for alias, targets in aliases.items():
            self.build(alias, "phony", *targets)

        self.lines.append("default static")
        ninja_file = ROOT / "build.ninja"
        ninja_file.write_text("\n".join(self.lines) + "\n")
        return ninja_file

def run_cmd(*cmd: str, cwd: Path = ROOT) -> None:
    subprocess.run(cmd, cwd=cwd, check=True)

def write_compdb() -> None:
    compdb_path = ROOT / "compile_commands.json"
    with compdb_path.open("w", encoding="utf-8") as handle:
        subprocess.run(
            ["ninja", "-t", "compdb", "cc", "cc_test", "cc_donna"],
            cwd=ROOT,
            stdout=handle,
            check=True,
        )


def fetch_donna() -> None:
    dest = ROOT / "deps/donna/curve25519_donna.c"
    if dest.exists():
        return
    
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        run_cmd("git", "clone", "--depth", "1", "https://github.com/agl/curve25519-donna.git", tmp,)
        shutil.copy(Path(tmp) / "curve25519-donna.c", dest)


def clean_donna() -> None:
    for c_file in (ROOT / "deps/donna").glob("*.c"):
        c_file.unlink()


def clean_build() -> None:
    for folder in ["build", "lib", "bin", "asm"]:
        shutil.rmtree(ROOT / folder, ignore_errors=True)
    for generated in ["build.ninja", "compile_commands.json"]:
        (ROOT / generated).unlink(missing_ok=True)


def build_tester() -> None:
    (ROOT / "bin").mkdir(exist_ok=True)
    run_cmd(
        "rustc",
        "-C",
        "opt-level=3",
        "-C",
        "lto=thin",
        "-C",
        "target-cpu=native",
        "-C",
        "codegen-units=1",
        "utils/tester/src/main.rs",
        "-o",
        f"bin/tester{EXE}",
    )


def execute_tests(mode: str, kind: str) -> None:
    failed: list[str] = []
    cwd = ROOT if WIN else ROOT / "tests"
    for name in discover_tests():
        print(f"=== {name} ===", flush=True)
        exe = ROOT / "build" / mode / "tests" / kind / f"{name}{EXE}"
        if subprocess.run([str(exe)], cwd=cwd).returncode != 0:
            failed.append(name)
    if failed:
        sys.exit(f"failed: {', '.join(failed)}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("target", nargs="?", default="static", choices=TARGETS)
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--arch", default="AVX2", help="Windows only")
    parser.add_argument("--log-level", type=int)
    return parser.parse_args()


def resolve_log_level(args: argparse.Namespace) -> int:
    if args.log_level is not None:
        return args.log_level
    if args.debug:
        return 1
    return 2 if WIN else 0


def main() -> None:
    args = parse_args()

    standalone_actions = {
        "clean": clean_build,
        "clean-donna": clean_donna,
        "donna": fetch_donna,
        "tester": build_tester,
    }
    if args.target in standalone_actions:
        standalone_actions[args.target]()
        return

    if WIN and args.target in {"dyn", "bin-shared", "test-shared"}:
        sys.exit("shared builds aren't set up for Windows yet")
    if not shutil.which("ninja"):
        sys.exit("ninja not found")

    mode = "debug" if args.debug else "release"
    log_level = resolve_log_level(args)
    tc = build_toolchain(mode, args.arch, log_level)

    NinjaBuilder(mode, tc).generate()
    write_compdb()

    if args.target in {"test", "test-shared"}:
        kind = "shared" if args.target == "test-shared" else "static"
        fetch_donna()
        run_cmd("ninja", f"tests-{kind}")
        execute_tests(mode, kind)
    elif args.target == "run":
        run_cmd("ninja", "bin")
        run_cmd(str(ROOT / "bin" / f"cdiscord{EXE}"))
    else:
        run_cmd("ninja", args.target)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode)