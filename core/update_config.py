"""Où chercher les mises à jour, et quelles signatures accepter.

PUBLIC_KEYS contient les clés publiques Ed25519 (base64) acceptées. Elles ne sont pas secrètes.
``tools/release.py keygen`` ajoute la tienne ici. Liste vide = mises à jour désactivées.
Pour changer de clé : publier une version qui contient l'ancienne ET la nouvelle, signée avec l'ancienne.
"""
REPO = "maldoq/lympha-xdr-orgona"
API_URL = f"https://api.github.com/repos/{REPO}/releases?per_page=30"
RELEASES_PAGE = f"https://github.com/{REPO}/releases"
PUBLIC_KEYS: tuple[str, ...] = ("y802/QoHWp5+OUeW2DB6jKVvuKJDF2L0t3bZ43n41ns=",)
