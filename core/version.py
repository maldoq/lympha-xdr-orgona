"""Version de Lympha : seule source pour l'interface, les propriétés de l'exe et l'étiquette (tag) GitHub."""
VERSION = "0.13.0"
CHANNEL = "beta"  # "" pour une version stable
VERSION_LABEL = f"{VERSION} {CHANNEL}".strip()
TAG = f"v{VERSION}-{CHANNEL}" if CHANNEL else f"v{VERSION}"
