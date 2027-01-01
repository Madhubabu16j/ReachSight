"""Build the release files, the same way locally and on GitHub Actions. Run it on the system you build for.

    python tools/build_windows.py

Needs PyInstaller and build (pip install pyinstaller build). Output, for version X:
  on Windows
    dist/ReachSight-X-windows-x64.exe   the app and the command line as one Windows program; no Python needed
    dist/reachsight-X-py3-none-any.whl  for Windows, Linux and macOS with Python 3.10+  (pipx install FILE)
  on macOS
    dist/ReachSight-X-macos-ARCH.zip    ReachSight.app (open it to get the window); the command line is
                                        ReachSight.app/Contents/MacOS/ReachSight
  on Linux
    dist/ReachSight-X-linux-x64.tar.gz  one program, ReachSight: run it with no arguments for the window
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
    plat = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    exe = f"ReachSight-{ver}-windows-x64" if plat == "windows" else "ReachSight"
    # A console program: with no arguments it opens the window (the console closes with it when started from
    # Explorer); with arguments it is the command line. Test modules are never needed.
    # On macOS: an app bundle (double-click opens the window); on Linux: one program file.
    shape = {"windows": ["--onefile", "--icon", os.path.join(ROOT, "assets", "reachsight.ico"), "--version-file", vf],
             "macos": ["--windowed", "--osx-bundle-identifier", "io.github.madhubabu16j.reachsight"],
             "linux": ["--onefile"]}[plat]
    cmd = [sys.executable, "-m", "PyInstaller", *shape, "--noconfirm", "--clean", "--name", exe,
           "--add-data", f"{os.path.join(ROOT, 'reachsight', 'logo.png')}{os.pathsep}reachsight",
           "--add-data", f"{os.path.join(ROOT, 'reachsight', 'demo')}{os.pathsep}reachsight/demo",
           "--hidden-import", "reachsight.gui", "--hidden-import", "reachsight.html", "--hidden-import", "reachsight.report",
           "--hidden-import", "reachsight.prove", "--hidden-import", "reachsight.ask", "--hidden-import", "reachsight.office",
           "--hidden-import", "reachsight.collect.aws", "--hidden-import", "reachsight.collect.azure",
           "--hidden-import", "reachsight.collect.gcp", "--hidden-import", "reachsight.export.aws",
           "--hidden-import", "reachsight.export.azure", "--hidden-import", "reachsight.export.gcp",
           "--exclude-module", "unittest", "--exclude-module", "pydoc", "--exclude-module", "doctest",
           # never used (clouds are read by their own command-line tools, Ask talks to a model on this computer
           # over plain http): leaving out the TLS/crypto libraries alone saves about 5 MB
           *[x for m in ("ssl", "_ssl", "_hashlib", "sqlite3", "_sqlite3", "asyncio", "multiprocessing", "xmlrpc",
                         "lib2to3", "pydoc_data", "distutils", "setuptools", "pkg_resources", "curses", "turtle",
                         "tkinter.tix", "_decimal", "decimal", "lzma", "_lzma", "bz2", "_bz2")
             for x in ("--exclude-module", m)],
           "--paths", ROOT, "--distpath", DIST, "--workpath", os.path.join(BUILD, "work"), "--specpath", BUILD]
    subprocess.run(cmd + [entry], check=True, cwd=ROOT)
    if plat == "windows":
        subprocess.run([sys.executable, "-m", "build", "--wheel", "--outdir", DIST, ROOT], check=True, cwd=ROOT)
        shutil.rmtree(os.path.join(ROOT, "reachsight.egg-info"), ignore_errors=True)
    elif plat == "macos":
        arch = os.uname().machine
        zipname = os.path.join(DIST, f"ReachSight-{ver}-macos-{arch}.zip")
        # ditto keeps the bundle's links and permissions, which a plain zip would break
        subprocess.run(["ditto", "-c", "-k", "--keepParent", os.path.join(DIST, "ReachSight.app"), zipname], check=True)
        shutil.rmtree(os.path.join(DIST, "ReachSight.app"))
        shutil.rmtree(os.path.join(DIST, "ReachSight"), ignore_errors=True)
        if os.path.isfile(os.path.join(DIST, "ReachSight")):
            os.remove(os.path.join(DIST, "ReachSight"))
    else:
        import tarfile
        with tarfile.open(os.path.join(DIST, f"ReachSight-{ver}-linux-x64.tar.gz"), "w:gz") as t:
            t.add(os.path.join(DIST, "ReachSight"), arcname="ReachSight")
        os.remove(os.path.join(DIST, "ReachSight"))
    names = sorted(n for n in os.listdir(DIST) if n != "SHA256SUMS.txt")
    with open(os.path.join(DIST, "SHA256SUMS.txt"), "w", newline="\n") as fh:
        for n in names:
            fh.write(f"{sha256(os.path.join(DIST, n))}  {n}\n")
    for n in names + ["SHA256SUMS.txt"]:
        print(f"{os.path.getsize(os.path.join(DIST, n)):>12,}  dist/{n}")


if __name__ == "__main__":
    main()
