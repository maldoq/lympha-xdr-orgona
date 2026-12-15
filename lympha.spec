# Construction : .\.venv\Scripts\python.exe -m PyInstaller lympha.spec --noconfirm
# Résultat     : dist\Lympha.exe (un seul fichier, sans console)
import sys

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
)

sys.path.insert(0, SPECPATH)
from core.version import CHANNEL, PROJECT_CODE, PROJECT_LABEL, VERSION, VERSION_LABEL

numbers = tuple((int(n) for n in (VERSION.split(".") + ["0"] * 4)[:4]))
name = "Lympha"  # nom fixe : les mises à jour remplacent ce fichier
version = VSVersionInfo(
    ffi=FixedFileInfo(filevers=numbers, prodvers=numbers, flags=0x2 if CHANNEL else 0, mask=0x3F),
    kids=[
        StringFileInfo([StringTable("040C04B0", [
            StringStruct("CompanyName", "Gestiona"),
            StringStruct("FileDescription", "Lympha"),
            StringStruct("Comments", f"{PROJECT_LABEL} ({PROJECT_CODE})"),
            StringStruct("FileVersion", VERSION_LABEL),
            StringStruct("InternalName", "Lympha"),
            StringStruct("OriginalFilename", f"{name}.exe"),
            StringStruct("ProductName", "Lympha"),
            StringStruct("ProductVersion", VERSION_LABEL),
        ])]),
        VarFileInfo([VarStruct("Translation", [0x040C, 1200])]),
    ],
)

a = Analysis(
    ["main.py"],
    pathex=[SPECPATH],
    datas=[("config/rules.toml", "config"), ("gui/assets", "gui/assets")],
    excludes=["tkinter", "PIL", "pypdf", "PySide6.QtNetwork", "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtPdf"],
)
# Bibliothèques Qt embarquées par défaut mais inutiles ici (OpenGL logiciel, traductions, PDF, clavier virtuel).
UNUSED = ("opengl32sw.dll", "qt6pdf.dll", "qpdf.dll", "qt6quick.dll", "qt6qml", "qt6virtualkeyboard",
          "qtvirtualkeyboardplugin.dll", "\translations\\")
keep = lambda entry: not any(u in ("\\" + entry[0].replace("/", "\\")).lower() for u in UNUSED)
a.binaries = [b for b in a.binaries if keep(b)]
a.datas = [d for d in a.datas if keep(d)]

exe = EXE(
    PYZ(a.pure), a.scripts, a.binaries, a.datas,
    name=name, icon="gui/assets/lympha.ico", version=version, console=False, upx=False,
)
