#!/usr/bin/env python3
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WIN = sys.platform == "win32"
EXE = ".exe" if WIN else ""

# Your Makefile and .ps1 scripts use different layouts, so detect it
SRC_DIRS = ["crypto", "net", "tls", "utils"]
INTERNAL = "internal"
SKIP_DIRS = {"posix"} if WIN else {"windows", "win32"}
SKIP_TESTS = {"test_chacha20_diff"} if WIN else set()  # needs libsodium

SAN = "-fsanitize=address,leak,undefined"
TARGETS = ["static", "dyn", "bin", "bin-shared", "run", "asm", "test",
           "test-shared", "tester", "donna", "clean", "clean-donna"]


def toolchain(mode, arch, log):
    debug = mode == "debug"
    inc = ["-Iinclude", f"-I{INTERNAL}"]
    defs = ["-D_POSIX_C_SOURCE=200809L", f"-DLOG_LEVEL={log}"]

    if WIN:
        base = ["/nologo", "/std:c17", "/W4", f"/arch:{arch}",
                "-D_CRT_SECURE_NO_WARNINGS", *inc, *defs]
        opt = ["/Od", "/Z7"] if debug else [
            "/O2", "/clang:-O3", "/clang:-fomit-frame-pointer",
            "/clang:-fno-math-errno", "/clang:-mllvm",
            "/clang:-inline-threshold=1000"]
        lto = [] if debug else ["-flto"]
        link = "lld-link /nologo /SUBSYSTEM:CONSOLE" + (" /DEBUG" if debug else "")
        return {
            "cc": "clang-cl", "obj": ".obj", "asm": ".asm",
            "lib": "lib/cord.lib",
            "cflags": base + opt + lto,
            "asmflags": base + opt,  # no LTO, so you get real assembly
            "test_cflags": base + opt + lto + ["-Ideps/donna", "/wd4996"],
            "donna_cflags": base + opt + lto + ["/w"],
            "deps": "msvc",
            "compile": "$cc $flags /showIncludes /c $in /Fo$out",
            "assemble": "$cc $flags /showIncludes /c $in /FA /Fa$out /Fo$out.obj",
            "archive": "llvm-lib /nologo /OUT:$out $in",
            "link": f"{link} $in /OUT:$out $libs",
            "link_test": f"{link} $in /OUT:$out $libs",
        }

    base = ["-std=c99", *inc, *defs]
    strict = ["-Weverything", "-Wno-unsafe-buffer-usage",
              "-Wno-declaration-after-statement", "-Wno-padded"]
    opt = (["-g", "-O0", SAN, "-fno-omit-frame-pointer"] if debug
           else ["-O3", "-march=native", "-fstack-usage"])
    san = [SAN] if debug else []
    test = ["-std=c99", "-O2", "-g", "-D_POSIX_C_SOURCE=200809L", *inc,
            "-Ideps/donna", *san]
    san_s = " ".join(san)
    exe_s = SAN if debug else "-static -s"
    return {
        "cc": "clang", "obj": ".o", "asm": ".s",
        "lib": "lib/libcord.a",
        "cflags": base + strict + opt,
        "asmflags": base + strict + opt,
        "test_cflags": test + [
            "-Wall", "-Wno-jump-misses-init", "-Wno-unsafe-buffer-usage",
            "-Wno-declaration-after-statement", "-Wno-c++-keyword",
            "-Wno-padded"],
        "donna_cflags": ["-std=c99", "-O2", "-w", "-D_POSIX_C_SOURCE=200809L"],
        "deps": "gcc",
        "compile": "$cc $flags -MMD -MF $out.d -c $in -o $out",
        "assemble": "$cc $flags -MMD -MF $out.d -S -masm=intel $in -o $out",
        "archive": "rm -f $out && ar rcs $out $in",
        "link": f"$cc $in -o $out {exe_s} $libs",
        "link_test": f"$cc $in -o $out {san_s} $libs",
        "shared": f"$cc -shared $in -o $out -Wl,-soname,libcord.so {san_s}",
        "link_dyn": f"$cc $in -o $out '-Wl,-rpath,$$ORIGIN/../lib' {san_s}",
        "link_test_dyn": f"$cc $in -o $out {san_s} $libs "
                         "'-Wl,-rpath,$$ORIGIN/../../../../lib'",
    }


def test_names():
    return sorted(p.stem for p in (ROOT / "tests").glob("test_*.c")
                  if p.stem not in SKIP_TESTS)


def generate(mode, t):
    out = ["builddir = build", f"cc = {t['cc']}"]
    for key in ["cflags", "asmflags", "test_cflags", "donna_cflags"]:
        out.append(f"{key} = {' '.join(t[key])}")

    def rule(name, command, flags=None):
        out.append(f"rule {name}")
        if flags:
            command = command.replace("$flags", f"${flags}")
            out.append(f"  deps = {t['deps']}")
            if t["deps"] == "gcc":
                out.append("  depfile = $out.d")
        out.append(f"  command = {command}")

    rule("cc", t["compile"], "cflags")
    rule("cc_test", t["compile"], "test_cflags")
    rule("cc_donna", t["compile"], "donna_cflags")
    rule("asm", t["assemble"], "asmflags")
    if not WIN:
        rule("cc_pic", t["compile"].replace("$flags", "$flags -fPIC"), "cflags")
    for name in ["archive", "link", "link_test", "shared", "link_dyn",
                 "link_test_dyn"]:
        if name in t:
            rule(name, t[name])

    def build(target, rule_name, *inputs):
        out.append(f"build {target}: {rule_name} {' '.join(inputs)}")
        return target

    def obj(src, rule_name="cc", kind="obj"):
        stem = Path(src).with_suffix("").as_posix()
        return build(f"build/{mode}/{kind}/{stem}{t['obj']}", rule_name, src)

    sources = sorted(
        p.relative_to(ROOT).as_posix()
        for d in SRC_DIRS for p in (ROOT / d).rglob("*.c")
        if not SKIP_DIRS & set(p.relative_to(ROOT).parts))

    lib = build(t["lib"], "archive", *[obj(s) for s in sources])
    asms = [build(f"build/{mode}/asm/{Path(s).with_suffix('').as_posix()}{t['asm']}",
                  "asm", s) for s in sources]
    main_o = obj("tests/main.c")
    exe = build(f"bin/cdiscord{EXE}", "link", main_o, lib)
    aliases = {"static": [lib], "bin": [exe], "asm": asms}

    libraries = {"static": ("link_test", lib)}
    if not WIN:
        so = build("lib/libcord.so", "shared",
                   *[obj(s, "cc_pic", "pic") for s in sources])
        aliases["dyn"] = [so]
        aliases["bin-shared"] = [
            build("bin/cdiscord-shared", "link_dyn", main_o, so)]
        libraries["shared"] = ("link_test_dyn", so)

    donna = obj("deps/donna/curve25519_donna.c", "cc_donna")
    test_objs = {n: obj(f"tests/{n}.c", "cc_test") for n in test_names()}
    for kind, (link, library) in libraries.items():
        targets = aliases[f"tests-{kind}"] = []
        for name, test_o in test_objs.items():
            extra = [donna] if name == "test_fe" else []
            targets.append(build(f"build/{mode}/tests/{kind}/{name}{EXE}",
                                 link, test_o, *extra, library))
            if name == "test_chacha20_diff":
                out.append("  libs = -lsodium")

    for alias, targets in aliases.items():
        build(alias, "phony", *targets)
    out.append("default static")
    (ROOT / "build.ninja").write_text("\n".join(out) + "\n")


def run(*cmd, cwd=ROOT):
    subprocess.run(cmd, cwd=cwd, check=True)


def compdb():
    with open(ROOT / "compile_commands.json", "w") as f:
        subprocess.run(["ninja", "-t", "compdb", "cc", "cc_test", "cc_donna"],
                       cwd=ROOT, stdout=f, check=True)


def get_donna():
    dest = ROOT / "deps/donna/curve25519_donna.c"
    if dest.exists():
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        run("git", "clone", "--depth", "1",
            "https://github.com/agl/curve25519-donna.git", tmp)
        shutil.copy(Path(tmp) / "curve25519-donna.c", dest)


def clean_donna():
    for f in (ROOT / "deps/donna").glob("*.c"):
        f.unlink()


def clean():
    for d in ["build", "lib", "bin", "asm"]:
        shutil.rmtree(ROOT / d, ignore_errors=True)
    for f in ["build.ninja", "compile_commands.json"]:
        (ROOT / f).unlink(missing_ok=True)


def build_tester():
    (ROOT / "bin").mkdir(exist_ok=True)
    run("rustc", "-C", "opt-level=3", "-C", "lto=thin",
        "-C", "target-cpu=native", "-C", "codegen-units=1",
        "utils/tester/src/main.rs", "-o", f"bin/tester{EXE}")


def run_tests(mode, kind):
    failed = []
    for name in test_names():
        print(f"=== {name} ===", flush=True)
        exe = ROOT / "build" / mode / "tests" / kind / f"{name}{EXE}"
        cwd = ROOT if WIN else ROOT / "tests"
        if subprocess.run([exe], cwd=cwd).returncode != 0:
            failed.append(name)
    if failed:
        sys.exit(f"failed: {', '.join(failed)}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("target", nargs="?", default="static", choices=TARGETS)
    p.add_argument("--debug", action="store_true")
    p.add_argument("--arch", default="AVX512", help="Windows only")
    p.add_argument("--log-level", type=int)
    args = p.parse_args()

    simple = {"clean": clean, "clean-donna": clean_donna,
              "donna": get_donna, "tester": build_tester}
    if args.target in simple:
        simple[args.target]()
        return
    if WIN and args.target in ("dyn", "bin-shared", "test-shared"):
        sys.exit("shared builds aren't set up for Windows yet")
    if not shutil.which("ninja"):
        sys.exit("ninja not found")

    mode = "debug" if args.debug else "release"
    log = args.log_level
    if log is None:
        log = 1 if args.debug else (2 if WIN else 0)
    generate(mode, toolchain(mode, args.arch, log))
    compdb()

    if args.target in ("test", "test-shared"):
        kind = "shared" if args.target == "test-shared" else "static"
        get_donna()
        run("ninja", f"tests-{kind}")
        run_tests(mode, kind)
    elif args.target == "run":
        run("ninja", "bin")
        run(str(ROOT / "bin" / f"cdiscord{EXE}"))
    else:
        run("ninja", args.target)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(e.returncode)