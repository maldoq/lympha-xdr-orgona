"""Signature et publication des versions de Lympha. À lancer sur le PC de l'éditeur, jamais sur GitHub.

    python tools/release.py keygen                  une seule fois : crée la clé de signature
    python tools/release.py publish v0.10.0-beta    signe le brouillon construit par GitHub, puis le publie

La clé privée est chiffrée par une phrase secrète et rangée dans %USERPROFILE%\\.lympha\\signing-key.pem.
Elle ne doit aller ni sur GitHub ni dans un message. Garde une copie hors ligne : sans elle, plus de mise à jour.
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from core import update_config, updater  # noqa: E402

KEY_PATH = Path.home() / ".lympha" / "signing-key.pem"
CONFIG = ROOT / "core" / "update_config.py"


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def sign_release(exe: Path, tag: str, key: Ed25519PrivateKey) -> list[Path]:
    """Écrit update.json et update.json.sig à côté de l'exe."""
    data = exe.read_bytes()
    manifest = {"tag": tag, "file": updater.EXE_NAME, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    raw = json.dumps(manifest, indent=1).encode()
    paths = [exe.with_name(updater.MANIFEST_NAME), exe.with_name(updater.SIGNATURE_NAME)]
    paths[0].write_bytes(raw)
    paths[1].write_bytes(base64.b64encode(key.sign(raw)))
    return paths


def keygen() -> None:
    if KEY_PATH.exists():
        sys.exit(f"Une clé existe déjà : {KEY_PATH}. Rien n'a été changé.")
    text = CONFIG.read_text(encoding="utf-8")
    empty = "PUBLIC_KEYS: tuple[str, ...] = ()"
    if empty not in text:
        sys.exit("Une clé publique est déjà enregistrée dans core/update_config.py. Rien n'a été changé.")
    passphrase = getpass.getpass("Phrase secrète (12 caractères minimum, rien ne s'affiche) : ")
    if len(passphrase) < 12:
        sys.exit("Phrase trop courte. Rien n'a été créé.")
    if getpass.getpass("Encore une fois : ") != passphrase:
        sys.exit("Les deux phrases sont différentes. Rien n'a été créé.")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.BestAvailableEncryption(passphrase.encode()))
    KEY_PATH.parent.mkdir(exist_ok=True)
    KEY_PATH.write_bytes(pem)
    CONFIG.write_text(text.replace(empty, f'PUBLIC_KEYS: tuple[str, ...] = ("{public_key_b64(key)}",)'),
                      encoding="utf-8")
    print(f"Clé privée : {KEY_PATH}\nCopie-la sur une clé USB et retiens la phrase secrète.")
    print("Clé publique ajoutée à core/update_config.py : commite ce fichier avant de créer le tag.")


def gh(*args: str) -> str:
    try:
        done = subprocess.run(["gh", *args, "--repo", update_config.REPO], capture_output=True, encoding="utf-8")
    except FileNotFoundError:
        sys.exit("GitHub CLI est absent. Installe-le (winget install GitHub.cli), puis lance « gh auth login ».")
    if done.returncode:
        sys.exit(f"GitHub a refusé « gh {' '.join(args[:2])} » :\n{done.stderr.strip()}")
    return done.stdout


def publish(tag: str) -> None:
    if updater.parse_version(tag) is None:
        sys.exit("Étiquette attendue : v0.10.0-beta, v0.10.0-beta.2 ou v1.0.0.")
    if not KEY_PATH.exists():
        sys.exit(f"Clé introuvable : {KEY_PATH}")
    release = json.loads(gh("release", "view", tag, "--json", "isDraft,assets"))
    if not release["isDraft"]:
        sys.exit(f"{tag} est déjà publiée. Rien n'a été changé.")
    with tempfile.TemporaryDirectory() as folder:
        gh("release", "download", tag, "--pattern", updater.EXE_NAME, "--dir", folder)
        exe = Path(folder) / updater.EXE_NAME
        print(f"{tag} : {exe.stat().st_size / 1e6:.1f} Mo\nSHA-256 {hashlib.sha256(exe.read_bytes()).hexdigest()}")
        print("Compare cette empreinte à celle affichée par la construction dans l'onglet Actions de GitHub.")
        if input("Identique ? Publier pour tous les utilisateurs ? (oui/non) ").strip().lower() != "oui":
            sys.exit("Annulé : la version reste un brouillon.")
        try:
            key = serialization.load_pem_private_key(KEY_PATH.read_bytes(),
                                                     getpass.getpass("Phrase secrète : ").encode())
        except ValueError:
            sys.exit("Phrase secrète incorrecte. La version reste un brouillon.")
        if public_key_b64(key) not in update_config.PUBLIC_KEYS:
            sys.exit("Cette clé ne correspond pas à core/update_config.py : Lympha refuserait la mise à jour.")
        files = sign_release(exe, tag, key)
        gh("release", "upload", tag, *map(str, files), "--clobber")
    gh("release", "edit", tag, "--draft=false", f"--prerelease={str(updater.is_beta(tag)).lower()}")
    print(f"Publié : {update_config.RELEASES_PAGE}/tag/{tag}")


if __name__ == "__main__":
    if sys.argv[1:] == ["keygen"]:
        keygen()
    elif len(sys.argv) == 3 and sys.argv[1] == "publish":
        publish(sys.argv[2])
    else:
        sys.exit(re.sub(r"\n\n.*", "", __doc__, count=1, flags=re.S) + "\n\nUsage : keygen | publish <tag>")
