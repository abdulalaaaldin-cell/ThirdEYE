# PyInstaller build recipe for ThirdEYE.exe  ->  run build.bat (don't run this file directly)
# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

# Files bundled INSIDE the exe (read-only). Secrets (.env) are deliberately NOT here.
datas = [
    ("index.html", "."),
    ("dashboard.html", "."),
    ("assets/logo.png", "assets"),
    ("assets/icon.png", "assets"),
    ("assets/icon.ico", "assets"),
    ("leaks.db", "."),              # starting database, copied next to the exe on first run
    ("records_input.csv", "."),
    ("domain_contacts.csv", "."),
    ("sample_leaks.csv", "."),
    ("env_example.txt", "."),
]

hiddenimports = collect_submodules("uvicorn") + ["webview"]

a = Analysis(
    ["app.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=["tkinter", "matplotlib", "numpy", "pandas"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="ThirdEYE",
    icon="assets/icon.ico",
    console=False,          # no black console window
    upx=False,              # UPX often triggers antivirus false positives
)
