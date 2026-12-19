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
    if args == ["--uninstall"]:
        from gui.install_ui import run_uninstall
        return run_uninstall()
    from core import instance
    option = {args[0]: args[1]} if len(args) == 2 else {}
    background = args == ["--background"]
    owned = instance.Instance()
    # Après une mise à jour, la nouvelle version doit démarrer quoi qu'il arrive : sinon l'ancienne est remise.
    if not owned.acquire() and "--updated" not in option and (background or instance.send(instance.SHOW)):
        return 0  # déjà ouvert : l'autre instance affiche sa fenêtre
    window = MainWindow(updated_token=option.get("--updated"), installed_from=option.get("--installed"),
                        owned=owned)
    if not (background and window.tray.available):
        window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
