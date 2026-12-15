"""Point d'entrée de l'application graphique : ``python main.py``."""
import sys
from pathlib import Path


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 4 and args[0] == "--apply-update" and getattr(sys, "frozen", False):
        from core.updater import apply_update  # sans interface : remplace l'ancienne version puis se ferme
        return apply_update(Path(args[1]), int(args[2]), args[3])

    from gui.app import MainWindow, create_app
    app = create_app()
    window = MainWindow(updated_token=args[1] if len(args) == 2 and args[0] == "--updated" else None)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
