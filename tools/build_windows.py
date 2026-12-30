"""Build the release files, the same way locally and on GitHub Actions.

    python tools/build_windows.py

Needs PyInstaller and build (pip install pyinstaller build). Output, for version X:
    dist/ReachSight-X-windows-x64.exe   the app and the command line as one Windows program; no Python needed
    dist/reachsight-X-py3-none-any.whl  for Windows, Linux and macOS with Python 3.10+  (pipx install FILE)
    dist/SHA256SUMS.txt                 check a download with:  certutil -hashfile FILE SHA256  (Windows)
                                                                 sha256sum -c SHA256SUMS.txt     (Linux, macOS)
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD, DIST = os.path.join(ROOT, "build"), os.path.join(ROOT, "dist")


def version():
    with open(os.path.join(ROOT, "reachsight", "__init__.py"), encoding="utf-8") as fh:
        return re.search(r'^__version__ = "([^"]+)"', fh.read(), re.M).group(1)


def version_file(ver, path):
    t = tuple([int(x) for x in re.findall(r"\d+", ver)[:3]] + [0])
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'ReachSight'),
      StringStruct('FileDescription', 'ReachSight - which servers, and which AI, can the internet really reach?'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'ReachSight'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', 'ReachSight.exe'),
      StringStruct('ProductName', 'ReachSight'),
      StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


ENTRY = '''import sys
from reachsight.__main__ import main
sys.exit(main())
'''


def main():
    ver = version()
    shutil.rmtree(BUILD, ignore_errors=True)
    shutil.rmtree(DIST, ignore_errors=True)
    os.makedirs(BUILD)
    os.makedirs(DIST)
    vf = os.path.join(BUILD, "version.txt")
    version_file(ver, vf)
    entry = os.path.join(BUILD, "ReachSight.py")
    with open(entry, "w", encoding="utf-8") as fh:
        fh.write(ENTRY)
    exe = f"ReachSight-{ver}-windows-x64"
    # A console program: with no arguments it opens the window (the console closes with it when started from
    # Explorer); with arguments it is the command line. Test modules are never needed.
    cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--noconfirm", "--clean", "--name", exe,
           "--icon", os.path.join(ROOT, "assets", "reachsight.ico"), "--version-file", vf,
           "--add-data", f"{os.path.join(ROOT, 'reachsight', 'logo.png')}{os.pathsep}reachsight",
           "--add-data", f"{os.path.join(ROOT, 'reachsight', 'demo')}{os.pathsep}reachsight/demo",
           "--hidden-import", "reachsight.gui", "--hidden-import", "reachsight.html", "--hidden-import", "reachsight.report",
           "--hidden-import", "reachsight.prove", "--hidden-import", "reachsight.ask",
           "--hidden-import", "reachsight.collect.aws", "--hidden-import", "reachsight.collect.azure",
           "--hidden-import", "reachsight.collect.gcp", "--hidden-import", "reachsight.export.aws",
           "--hidden-import", "reachsight.export.azure", "--hidden-import", "reachsight.export.gcp",
           "--exclude-module", "unittest", "--exclude-module", "pydoc", "--exclude-module", "doctest",
           "--paths", ROOT, "--distpath", DIST, "--workpath", os.path.join(BUILD, "work"), "--specpath", BUILD]
    subprocess.run(cmd + [entry], check=True, cwd=ROOT)
    subprocess.run([sys.executable, "-m", "build", "--wheel", "--outdir", DIST, ROOT], check=True, cwd=ROOT)
    shutil.rmtree(os.path.join(ROOT, "reachsight.egg-info"), ignore_errors=True)
    names = sorted(n for n in os.listdir(DIST) if n != "SHA256SUMS.txt")
    with open(os.path.join(DIST, "SHA256SUMS.txt"), "w", newline="\n") as fh:
        for n in names:
            fh.write(f"{sha256(os.path.join(DIST, n))}  {n}\n")
    for n in names + ["SHA256SUMS.txt"]:
        print(f"{os.path.getsize(os.path.join(DIST, n)):>12,}  dist/{n}")


if __name__ == "__main__":
    main()
