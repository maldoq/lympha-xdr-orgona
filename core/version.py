"""Version de Lympha : seule source pour l'interface, les propriétés de l'exe et l'étiquette (tag) GitHub."""
VERSION = "0.14.0"
CHANNEL = "beta"  # "" pour une version stable
VERSION_LABEL = f"{VERSION} {CHANNEL}".strip()
PROJECT_CODE = "O1P2"  # repère du projet dans l'écosystème Gestiona
PROJECT_LABEL = "Objectif 01 · Projet 2"
TAG = f"v{VERSION}-{CHANNEL}" if CHANNEL else f"v{VERSION}"
