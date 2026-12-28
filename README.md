# Lympha · O1P2

**Objectif 01 · Projet 2** de l'écosystème Gestiona.

Nettoyage disque, analyse mémoire et rangement de fichiers pour Windows,
avec une interface PySide6. Logo et icônes dans `branding/` (régénérer avec `branding\build_icons.py`).
Socle du futur EDR : le moteur (`core/`) n'a aucune dépendance à l'interface (`gui/`).

## Lancer

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
```

Pour nettoyer `C:\Windows\Temp`, lance l'application en administrateur.

## Construire l'exe

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe -m PyInstaller lympha.spec --noconfirm
```

Résultat : `dist\Lympha.exe`, un seul fichier, sans Python à installer.

L'exe utilise ses propres règles, `%LOCALAPPDATA%\Lympha\rules.toml`, copiées depuis `config/rules.toml` au premier
lancement puis jamais écrasées, même par une mise à jour. En développement, `config/rules.local.toml` (ignoré par git)
remplace `config/rules.toml` s'il existe : mets-y tes règles personnelles.

## Mises à jour

Lympha cherche une nouvelle version sur GitHub une fois par jour au plus (désactivable dans **Paramètres**). Rien ne
s'installe sans clic. Chaque version est signée (Ed25519) : Lympha refuse un fichier modifié, mal signé ou plus ancien.
Si la nouvelle version ne démarre pas, l'ancienne est remise en place.

## Installation

Au premier lancement, `Lympha.exe` propose de s'installer pour l'utilisateur courant, sans droits administrateur :

- `%LOCALAPPDATA%\Programs\Lympha` : le programme ;
- `%LOCALAPPDATA%\Lympha` : règles, journal, quarantaine et téléchargement des mises à jour ;
- un raccourci dans le menu Démarrer, et sur le Bureau si la case est cochée.

La désinstallation se fait dans Paramètres › Applications installées.

### Publier une version

Une seule fois, sur un PC sain : `python tools/release.py keygen`, puis commiter `core/update_config.py`.
Il faut aussi [GitHub CLI](https://cli.github.com) connecté (`gh auth login`).

1. Changer `VERSION` dans `core/version.py`, ajouter ses notes en tête de `core/changelog.py`, commiter et pousser.
2. Créer et pousser le tag, par exemple `git tag v0.10.0-beta` puis `git push origin v0.10.0-beta`.
3. GitHub teste le code, construit l'exe et prépare un brouillon (onglet Actions).
4. `python tools/release.py publish v0.10.0-beta` : compare l'empreinte, signe et publie.

La clé privée reste sur le PC de l'éditeur, chiffrée par une phrase secrète. Elle ne va jamais sur GitHub.

## Principes

- **Analyser d'abord** : chaque page montre ce qui va se passer ; rien n'est modifié sans « Nettoyer » / « Ranger » + confirmation.
- **Aucun écrasement** : un doublon devient `nom (1).ext`.
- **Rangement annulable** : chaque rangement est journalisé dans `%LOCALAPPDATA%\Lympha\journal`. Le dernier s'annule
  depuis **Rangement** ou **Activité**.
- **Jamais de suppression d'un fichier non classé** : il reste en place et apparaît en gris.
- Les jonctions et liens symboliques ne sont jamais suivis, et les dossiers racine (Documents, Bureau, `C:\`…) sont refusés comme cible de nettoyage.

## Pages

- **Accueil** : état du PC et actions conseillées.
- **Protection** : alertes à traiter, puis antivirus, USB, réseau, lancements et vérification d'un fichier.
- **Entretien** : nettoyage du disque, programmes ouverts, démarrage, applications restées actives, fiche du PC.
- **Rangement** : fichiers à ranger selon tes règles.
- **Activité** : alertes, nettoyages, rangements et fermetures, jour par jour. Gardé sur le PC, dans
  `%LOCALAPPDATA%\Lympha\activite.json`.
- **Paramètres** : tous les réglages.

## Protection

Première partie de l'EDR. Lympha **prévient**, Microsoft Defender **protège** : il faut garder les deux.

- **Defender** : exclusion ajoutée, protection coupée, virus détecté ou journal effacé (lu toutes les 20 secondes).
- **Tâches planifiées, services et pilotes** : comparés toutes les 2 minutes à la lecture précédente.
- **Programmes** : nom, emplacement et signature numérique, vérifiée sur le PC sans rien envoyer.

Une alerte déclenche une notification Windows et reste dans **Protection › À traiter**. L'historique est gardé dans
`%LOCALAPPDATA%\Lympha\securite.json`. Rien n'est retiré, désactivé ou mis en quarantaine sans clic.

Limites : pas d'analyse du contenu des fichiers ni de pilote dans le noyau de Windows. Un malware administrateur peut donc
arrêter Lympha ou lui échapper, et une action très rapide est vue après coup.

## USB

**Protection › Appareils USB** liste les appareils USB, y compris ceux intégrés au PC, et garde l'historique des branchements.

- **Verrou USB** : désactive les pilotes de stockage USB et interdit d'en installer un nouveau (règle `DenyDeviceIDs`).
  Une clé branchée reste inaccessible, même quand Lympha est fermé. « Autoriser cette fois » vaut jusqu'à son débranchement.
- **Bloquer cet appareil** : clé, caméra, Bluetooth, téléphone… Lympha explique d'abord ce qui ne marchera plus, et refuse
  de couper le dernier clavier ou la dernière souris.
- Un nouveau clavier USB, un verrou retiré ou un appareil bloqué qui remarche déclenchent une alerte.

Chaque changement demande l'accord administrateur. Limites : une clé piégée qui se présente comme un clavier n'est pas
bloquée, seulement signalée ; l'identité d'un appareil peut être copiée ; quand une clé est autorisée, une autre branchée
en même temps peut passer. Le blocage d'une clé jamais vue n'a pas été vérifié sur Windows Famille.

## Réseau et processeur

**Protection › Réseau** liste les programmes qui parlent à Internet, lus toutes les 3 secondes sans droits administrateur.

- Alerte si un programme sans signature reconnue contacte un port de minage, si un outil de Windows souvent détourné
  (`mshta`, `wscript`, `regsvr32`…) va sur Internet, ou si une fenêtre de commandes utilise un port inhabituel.
- Alerte si un programme sans signature ni fenêtre occupe au moins 15 % du processeur pendant 10 minutes.
- « Bloquer Internet » ajoute deux règles au pare-feu de Windows (groupe `Lympha`), avec l'accord administrateur. Les
  programmes de Windows ne sont jamais bloqués.

Limites : le contenu des échanges n'est pas lu ; une connexion très courte ou en UDP peut échapper à Lympha ; un malware
qui passe par le port 443 ressemble à un site ordinaire ; le minage sur la carte graphique n'est pas mesuré.

## Lancements (Sysmon)

**Protection › Lancements** active, avec l'accord administrateur,
[Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/overview), composant de
Windows 11 désactivé par défaut. Il enregistre chaque lancement de programme ; Lympha y cherche les enchaînements
typiques d'une attaque (`core/launches.py`).

- Réglage limité : lancements, accès à la mémoire de `lsass`, abonnements WMI et programmes modifiés en mémoire. Ni sites
  visités, ni fichiers ouverts, ni presse-papiers.
- Le journal (64 Mo au plus) contient les commandes, parfois avec un mot de passe : seuls les administrateurs et le compte
  qui a activé Sysmon peuvent le lire.
- Éteindre l'interrupteur retire Sysmon. Ni Sysmon ni Lympha ne bloquent un lancement : ils préviennent.

## Fichiers (empreintes)

**Protection › Vérifier un fichier** compare l'empreinte SHA-256 d'un fichier au
[Malware Hash Registry](https://hash.cymru.com/) de Team Cymru, gratuit pour un usage non commercial (`core/reputation.py`).

- La recherche passe par le DNS de Windows, sans chiffrement. Le fichier et son nom ne sortent jamais du PC.
- Rien n'est envoyé sans accord : la vérification automatique est désactivée par défaut.
- « Inconnu » ne veut pas dire « sain » : un malware récent ou modifié a une autre empreinte.

## Arrière-plan

- La croix garde Lympha près de l'horloge (réglable dans **Paramètres**). Clic droit › **Quitter** l'arrête.
  `--background` le lance sans fenêtre, et relancer le raccourci réveille l'instance déjà ouverte.
- **Me demander quand une application fermée continue de tourner** (désactivé par défaut) : Lympha attend 15 secondes sans
  fenêtre et sans activité, puis pose la question. Sans réponse, rien n'est fermé. Windows, les programmes protégés et
  les programmes partagés (Python, Java, terminaux…) ne sont jamais proposés.

## Ranger sans renommer

Dans **Rangement**, sélectionne un ou plusieurs fichiers puis **Ranger dans…** : tu choisis le dossier, et tu peux
retenir des mots du nom. Les prochains fichiers qui contiennent l'un de ces mots iront au même endroit. Les mots sont
cherchés entiers, sans tenir compte des accents, des majuscules ni du pluriel (« TP » ne reconnaît pas « http »).
Rien ne bouge avant « Ranger ».

## Nomenclature (facultative)

| Format | Exemple | Destination |
|---|---|---|
| `ECOLE_NIVEAU_COURS_TYPE_titre` | `UNIV_M1S1_SecuCloud_TP_Lab-01.docx` | `Documents\School\UNIV\Master 1\Semestre 1\Sécurité du cloud\TP\` |
| `ECOLE_NIVEAU_Admin_titre` | `UNIV_M1S1_Admin_EDT-novembre.xlsx` | `Documents\School\UNIV\Master 1\Semestre 1\Administratif\` |
| `PRO_Organisation_titre` | `PRO_Association_Budget.xlsx` | `Documents\Professional\Association\` |
| `PERSO_Categorie_titre` | `PERSO_CV_CV-anglais.pdf` | `Documents\Personal\CV\` |
| `FAM_Personne_titre` | `FAM_Parents_Assurance.pdf` | `Documents\Family\Parents\` |

- `NIVEAU` = cycle (`L`, `M`, `D`) + année + `S` + semestre : `M1S1`, `L2S4`, `L3S5`.
- `TYPE` ∈ `CM TD TP EXAM DEVOIR PROJET` → sous-dossiers `Cours TD TP Examens Devoirs Projets`.
- Le fichier garde son nom complet une fois rangé.
- Les codes (cours, organisations, catégories) sont traduits en noms de dossiers. Un code inconnu devient le nom du
  dossier tel quel. Pour un nouveau cours : **Paramètres › Règles de rangement**, règle « Cours », « Ajouter une ligne ».

## Configurer le rangement

**Paramètres › Règles de rangement** permet de créer, modifier, ordonner ou mettre en pause les règles, de choisir les dossiers
analysés et les fichiers ignorés, et d'essayer un nom de fichier sans rien déplacer. Le fichier précédent est copié dans
`%LOCALAPPDATA%\Lympha\sauvegardes` à chaque enregistrement (les 10 derniers sont gardés). Seule la section
`[organizer]` est réécrite, commentaires compris. Le reste (nettoyage, mémoire) se règle dans le fichier.
- Nouveau dossier : en français, majuscule initiale, accents et espaces autorisés, pas de `_`, pas de date
  (sauf une année seule).

## Structure

```
core/       moteur : cleaner, memory, startup, machine, organizer, updater (mises à jour signées), installer (installation),
            security (alertes et historique), defender (journal de Microsoft Defender),
            persistence (tâches planifiées et services), signature (signature numérique),
            usb (appareils, verrou et blocage),
            threats (règles d'alerte), process_info (descriptions), quarantine (retrait réversible),
            activity (historique des actions), leftovers (applications fermées encore actives), instance (une seule fenêtre),
            executor (exécution + annulation), config, rules_editor (règles modifiées depuis l'interface)
gui/        interface PySide6 : app (fenêtre + barre latérale), page_* (une par écran),
            widgets (cartes, badges, confirmations), theme (clair/sombre, icônes Segoe Fluent), relief (ombres douces)
config/     rules.toml : cibles de nettoyage, processus protégés, sources et règles de rangement
tools/      release.py : clé de signature et publication des versions
tests/      tests automatiques (sécurité, USB, mises à jour, installation, raccourcis, règles)
```
