"""Notes de version affichées dans Lympha. À compléter à chaque version : un test refuse une version sans notes."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

NEW, CHANGED, FIXED = "Nouveau", "Modifié", "Corrigé"
KINDS = (NEW, CHANGED, FIXED)


@dataclass(frozen=True)
class Release:
    version: str
    date: str
    sections: tuple[tuple[str, tuple[tuple[str, str], ...]], ...]  # (partie de Lympha, ((type, texte), …))
    published: bool = True  # False : construite avant l'ouverture du dépôt GitHub

    @property
    def counts(self) -> Counter:
        return Counter(kind for _name, changes in self.sections for kind, _text in changes)

    @property
    def total(self) -> int:
        return self.counts.total()


# De la plus récente à la plus ancienne.
RELEASES = (
    Release("0.20.0", "28/12/2026", (
        ("Présentation", (
            (NEW, "Page Accueil : l'état du PC en un coup d'œil, avec ce que Lympha te conseille de faire."),
            (NEW, "Page Activité : alertes, nettoyages, rangements et programmes fermés réunis, jour par jour."),
            (NEW, "Page Paramètres : tous les réglages au même endroit."),
            (CHANGED, "Menu plus court et nouveau style en relief doux, en clair comme en sombre."),
        )),
        ("Protection", (
            (CHANGED, "La page Sécurité devient Protection, sans onglets : les alertes à traiter d'abord, puis chaque surveillance."),
        )),
        ("Entretien", (
            (CHANGED, "Nettoyage, programmes ouverts, démarrage et fiche du PC sont réunis dans Entretien, avec des pages allégées."),
            (FIXED, "Lympha peut être quitté pendant la lecture de la Fiche du PC."),
        )),
        ("Rangement", (
            (NEW, "Le dernier rangement peut être annulé depuis la page Activité."),
            (CHANGED, "Page allégée : les filtres n'apparaissent qu'après l'analyse."),
            (FIXED, "« Tout cocher » n'ajoute plus de case aux fichiers non classés."),
        )),
    )),
    Release("0.19.0", "28/12/2026", (
        ("Fichiers", (
            (NEW, "Onglet Sécurité › Fichiers : compare un fichier à une base de malwares connus, sans l'envoyer. Seule son "
                  "empreinte sort du PC."),
            (NEW, "Bouton « Vérifier l'empreinte » dans les alertes qui concernent un programme."),
            (NEW, "Vérification automatique des programmes suspects, au choix (désactivée par défaut)."),
            (NEW, "Un malware reconnu peut être mis en quarantaine même si son nom et son dossier semblent normaux."),
        )),
    )),
    Release("0.18.1", "28/12/2026", (
        ("Sécurité", (
            (CHANGED, "Une menace déjà réglée par Defender est annoncée comme telle : Lympha dit qu'il n'y a plus rien à supprimer."),
            (CHANGED, "Le bouton « C'est normal » devient « Classer l'alerte » pour les alertes de Defender et de Sysmon."),
        )),
        ("Rangement", (
            (FIXED, "Avec un délai réglé à 0, un fichier créé à l'instant n'est plus ignoré."),
        )),
    )),
    Release("0.18.0", "28/12/2026", (
        ("Lancements", (
            (NEW, "Onglet Sécurité › Lancements : chaque programme lancé, avec sa commande et celui qui l'a lancé, grâce à Sysmon."),
            (NEW, "Alerte si un document ouvre une fenêtre de commandes, si un script est téléchargé puis exécuté, si des "
                  "sauvegardes sont effacées ou si un outil de Windows est détourné."),
            (NEW, "Les programmes suspects qui ne tournent que quelques secondes sont repérés aussi."),
            (NEW, "Alerte si l'enregistrement est coupé ou son journal effacé par autre chose que Lympha."),
        )),
        ("Désinstallation", (
            (NEW, "Lympha propose de retirer Sysmon s'il l'a activé."),
        )),
    )),
    Release("0.17.0", "28/12/2026", (
        ("Réseau", (
            (NEW, "Onglet Sécurité › Réseau : programmes qui utilisent Internet, avec leur origine et les adresses contactées."),
            (NEW, "Alerte si un programme inconnu contacte un port de minage, ou si un outil de Windows souvent détourné va sur Internet."),
            (NEW, "Bloquer Internet à un programme avec le pare-feu de Windows, même quand Lympha est fermé."),
        )),
        ("Processeur", (
            (NEW, "Alerte si un programme sans signature occupe le processeur pendant 10 minutes sans se montrer."),
        )),
        ("Listes", (
            (FIXED, "Les listes qui s'actualisent ne remontent plus toutes seules pendant que tu les parcours."),
        )),
        ("Désinstallation", (
            (NEW, "Lympha propose de rétablir Internet pour les programmes bloqués avant de se désinstaller."),
        )),
    )),
    Release("0.16.1", "27/12/2026", (
        ("Notes de version", (
            (NEW, "Une page présente toutes les versions de Lympha, avec un filtre par type de changement."),
            (NEW, "La fenêtre « Mises à jour » y mène directement."),
        )),
    )),
    Release("0.16.0", "27/12/2026", (
        ("USB", (
            (NEW, "Onglet Sécurité › USB : appareils branchés, historique et notifications."),
            (NEW, "Verrou USB : les clés et disques restent bloqués tant que tu ne les autorises pas, même quand Lympha est fermé."),
            (NEW, "Blocage d'un appareil précis (clé, caméra, Bluetooth, téléphone…), avec un avertissement sur ce qui ne marchera plus."),
            (NEW, "Alerte si un nouveau clavier apparaît, si le verrou est retiré ou si un appareil bloqué remarche."),
        )),
        ("Désinstallation", (
            (NEW, "Lympha propose de retirer le verrou USB avant de se désinstaller."),
        )),
    )),
    Release("0.15.0", "19/12/2026", (
        ("Sécurité", (
            (NEW, "Page Sécurité : alertes à traiter et historique conservé."),
            (NEW, "Surveillance de Microsoft Defender : exclusion ajoutée, protection coupée, virus détecté, journal effacé."),
            (NEW, "Surveillance des tâches planifiées, des services et des pilotes."),
            (NEW, "Vérification de la signature des programmes et des noms presque identiques à ceux de Windows."),
        )),
        ("Notifications", (
            (NEW, "Notification Windows à chaque alerte de sécurité. Un clic ouvre la bonne page."),
        )),
    )),
    Release("0.14.0", "19/12/2026", (
        ("Fenêtre", (
            (CHANGED, "La croix garde Lympha près de l'horloge. Clic droit › Quitter pour l'arrêter."),
            (CHANGED, "Relancer le raccourci ramène la fenêtre déjà ouverte."),
            (NEW, "Lancement discret avec Windows, désactivé par défaut."),
        )),
        ("Mémoire", (
            (NEW, "Onglet Arrière-plan : Lympha peut demander quoi faire quand une application fermée continue de tourner."),
        )),
    )),
    Release("0.13.1", "15/12/2026", (
        ("Interface", (
            (NEW, "Repère O1P2 à côté du nom, dans « Mises à jour » et dans les propriétés du fichier."),
        )),
    )),
    Release("0.13.0", "15/12/2026", (
        ("Rangement", (
            (NEW, "Règles, dossiers analysés et fichiers ignorés se configurent dans Lympha, avec un essai en direct."),
            (NEW, "« Ranger dans… » : choisir le dossier d'un fichier sans le renommer."),
        )),
        ("Interface", (
            (FIXED, "De petites fenêtres n'apparaissent plus un instant à l'ouverture."),
            (CHANGED, "Orgona devient Gestiona. Les réglages sont conservés."),
        )),
    )),
    Release("0.12.0", "15/12/2026", (
        ("Installation", (
            (NEW, "Installation dans un dossier dédié, avec menu Démarrer et raccourci sur le Bureau, sans droits administrateur."),
            (NEW, "Désinstallation depuis les Paramètres de Windows."),
        )),
        ("Mises à jour", (
            (FIXED, "Les mises à jour ne laissent plus de fichiers dans Téléchargements."),
        )),
    )),
    Release("0.11.0", "15/12/2026", (
        ("Alertes", (
            (NEW, "Alerte grave quand un programme suspect tourne ou s'ajoute au démarrage."),
            (NEW, "Suppression réversible : entrée retirée, programme arrêté, fichier en quarantaine."),
        )),
        ("Mémoire", (
            (NEW, "Description de chaque processus et de ce qui se passe si on le ferme."),
            (CHANGED, "Un programme qui imite un nom de Windows apparaît sur sa propre ligne."),
        )),
    )),
    Release("0.10.0", "15/12/2026", (
        ("Mises à jour", (
            (NEW, "Première version publiée sur GitHub."),
            (NEW, "Mises à jour signées, avec retour à l'ancienne version en cas d'échec."),
        )),
    )),
    Release("0.9.1", "15/12/2026", (
        ("Machine", (
            (NEW, "Fiche du matériel et du système, chacun dans son compartiment."),
            (NEW, "Copie d'un rapport sans numéro de série, adresses réseau ni noms."),
        )),
    ), published=False),
    Release("0.9.0", "10/12/2026", (
        ("Démarrage", (
            (NEW, "Tous les programmes au démarrage sont listés, y compris ceux du Microsoft Store."),
            (NEW, "Colonne « Risque » : Suspect ou À vérifier, avec la raison."),
            (CHANGED, "La liste se met à jour toute seule."),
        )),
    ), published=False),
    Release("0.8.0", "08/12/2026", (
        ("Lympha", (
            (NEW, "Premier exe : un seul fichier, sans Python à installer."),
            (NEW, "Nettoyage, mémoire, rangement et journal."),
        )),
    ), published=False),
)
