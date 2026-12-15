"""À quoi sert un processus, et que se passe-t-il si on le ferme ?

Trois sources, de la plus fiable à la moins précise :
  1. la liste ci-dessous, écrite pour Lympha ;
  2. la description inscrite dans le fichier par son éditeur (déclarative : un malware peut mentir) ;
  3. rien : on le dit clairement plutôt que d'inventer.
"""
from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass
from functools import lru_cache

from .threats import RISK_DANGER

SAFE, CARE, AVOID, UNKNOWN = "safe", "care", "avoid", "unknown"
CLOSE_LABEL = {SAFE: "Sans risque", CARE: "Avec précaution", AVOID: "Déconseillé", UNKNOWN: "Inconnu"}

# noms (séparés par des virgules, sans .exe) | description | conseil | effet de la fermeture (facultatif)
_KNOWN = """
system,registry,secure system,memcompression,memory compression,system idle process|Cœur de Windows|avoid|Windows ne peut pas fonctionner sans lui.
smss,csrss,wininit,winlogon,services,lsass,lsaiso,ngciso|Cœur de Windows : ouverture de session et sécurité|avoid|Le fermer fait planter ou redémarrer le PC.
svchost|Héberge les services de Windows (réseau, son, mises à jour…)|avoid|Plusieurs fonctions de Windows s'arrêteraient.
dwm|Affiche les fenêtres et les effets de Windows|avoid|L'écran clignoterait et des fenêtres pourraient se fermer.
explorer|Bureau, barre des tâches et Explorateur de fichiers|avoid|Le bureau et la barre des tâches disparaîtraient.
sihost,shellhost,shellexperiencehost,startmenuexperiencehost|Menu Démarrer, barre des tâches et notifications|avoid|Le menu Démarrer ou les notifications cesseraient de répondre un moment.
searchhost,searchapp|Fenêtre de recherche de Windows|safe|Windows la relance à la prochaine recherche.
searchindexer,searchprotocolhost,searchfilterhost|Indexe tes fichiers pour accélérer la recherche|avoid|La recherche serait plus lente.
fontdrvhost|Affiche les polices de caractères|avoid
ctfmon,textinputhost|Saisie au clavier, emoji et langues|avoid|La saisie de texte pourrait ne plus fonctionner.
taskhostw,backgroundtaskhost,dllhost,runtimebroker,applicationframehost|Fait tourner des tâches et des applications pour Windows|avoid|Des applications ouvertes pourraient se fermer.
conhost|Fenêtre de console des programmes en ligne de commande|avoid|La commande en cours serait interrompue.
spoolsv|Gère les impressions|avoid|Plus d'impression jusqu'au redémarrage.
audiodg|Traite le son de Windows|avoid|Le son serait coupé.
wmiprvse,wmiregistrationservice|Fournit des informations sur le PC aux autres programmes|avoid
wudfhost,dashost|Fait fonctionner des périphériques (capteurs, Bluetooth, imprimantes…)|avoid|Un périphérique pourrait cesser de répondre.
wlanext|Gère la connexion Wi-Fi|avoid|Le Wi-Fi pourrait se couper.
aggregatorhost|Envoie les données de diagnostic de Windows|avoid
useroobebroker|Assistant de configuration de Windows|safe
systemsettings|Application Paramètres de Windows|safe
taskmgr|Gestionnaire des tâches|safe
smartscreen|Vérifie les fichiers et sites avant leur ouverture (SmartScreen)|avoid|Une protection de Windows s'arrêterait.
msmpeng,mpdefendercoreservice,nissrv,defendersessionhelper|Antivirus Microsoft Defender|avoid|Ton PC ne serait plus protégé.
securityhealthservice,securityhealthsystray|Sécurité Windows : état de la protection et icône près de l'horloge|avoid|Tu ne verrais plus les alertes de sécurité.
rundll32|Outil Windows qui lance une fonction d'un autre fichier|care|Regarde quel programme l'utilise avant de le fermer.
cmd|Invite de commandes Windows|care|La commande en cours serait interrompue.
powershell,pwsh|PowerShell : exécute des commandes et des scripts|care|Le script en cours serait interrompu. Si tu n'as rien lancé, vérifie d'où il vient.
windowsterminal,openconsole|Terminal Windows|care|Les commandes en cours seraient interrompues.
wscript,cscript,mshta|Exécute des scripts Windows|care|Si tu n'as rien lancé, vérifie d'où il vient : les malwares l'utilisent souvent.
widgets,widgetservice,widgetboard,microsoftstartfeedprovider|Widgets de Windows (météo, actualités)|safe|Windows peut les relancer tout seul.
phoneexperiencehost,crossdeviceservice,crossdeviceresume|Lien avec ton téléphone (Mobile connecté)|safe|Les notifications du téléphone s'arrêteraient jusqu'à la prochaine ouverture.
gamebar,gamebarftserver,gamebarpresencewriter|Xbox Game Bar : captures et statistiques en jeu|safe
onedrive,onedrivelauncher,filecoauth|Synchronise tes fichiers avec OneDrive|care|La synchronisation s'arrêterait jusqu'à la réouverture.
msedge|Navigateur Microsoft Edge|care|Tes onglets se fermeraient.
msedgewebview2|Affiche des pages web à l'intérieur d'autres applications|care|Les applications qui l'utilisent perdraient leur affichage.
chrome|Navigateur Google Chrome|care|Tes onglets se fermeraient.
brave|Navigateur Brave|care|Tes onglets se fermeraient.
firefox|Navigateur Mozilla Firefox|care|Tes onglets se fermeraient.
opera,opera_gx|Navigateur Opera|care|Tes onglets se fermeraient.
bravecrashhandler,bravecrashhandler64,googlecrashhandler,googlecrashhandler64,crashpad_handler|Envoie un rapport quand une application plante|safe
googleupdate,braveupdate,microsoftedgeupdate,jusched,jucheck|Cherche les mises à jour d'un programme|safe|Les mises à jour seraient vérifiées plus tard.
winword|Microsoft Word|care|Les documents non enregistrés seraient perdus.
excel|Microsoft Excel|care|Les classeurs non enregistrés seraient perdus.
powerpnt|Microsoft PowerPoint|care|Les présentations non enregistrées seraient perdues.
onenote,onenotem|Microsoft OneNote|care
outlook,olk|Messagerie Outlook|care|Les brouillons en cours pourraient être perdus.
ms-teams,teams|Microsoft Teams|care|Un appel en cours serait coupé.
code|Éditeur Visual Studio Code|care|Les fichiers non enregistrés pourraient être perdus.
devenv|Visual Studio|care|Les fichiers non enregistrés seraient perdus.
idea64,pycharm64,webstorm64,studio64|Environnement de développement|care|Le travail non enregistré pourrait être perdu.
obsidian|Notes Obsidian|care
notion|Notes Notion|care
notepad,notepad++|Éditeur de texte|care|Le texte non enregistré pourrait être perdu.
claude|Application Claude|care|La conversation en cours serait interrompue.
cowork-svc|Service de l'application Claude|care
python,pythonw,py|Programme écrit en Python|care|Le script en cours serait interrompu.
node|Programme écrit en JavaScript (Node.js)|care|Le serveur ou l'outil en cours s'arrêterait.
java,javaw|Programme écrit en Java|care|Le programme en cours se fermerait.
git,git-remote-https,bash,sh|Git et son terminal|care|L'opération Git en cours serait interrompue.
mysqld|Base de données MySQL|care|Les applications qui l'utilisent ne trouveraient plus leurs données.
postgres,pg_ctl|Base de données PostgreSQL|care|Les applications qui l'utilisent ne trouveraient plus leurs données.
docker desktop,com.docker.backend,com.docker.build,docker|Docker : fait tourner des conteneurs|care|Tes conteneurs s'arrêteraient.
wslservice,wslhost,wslrelay,wsl|Linux dans Windows (WSL)|care|Tes sessions Linux s'arrêteraient.
vmmem,vmmemwsl|Mémoire utilisée par WSL ou une machine virtuelle|care|Arrête plutôt la machine virtuelle ou lance « wsl --shutdown ».
vmware,vmware-vmx|Machine virtuelle VMware|care|La machine virtuelle s'éteindrait brutalement.
vmware-tray|Icône VMware près de l'horloge|safe
vmware-authd,vmware-usbarbitrator64,vmnat,vmnetdhcp|Réseau, USB et droits des machines virtuelles VMware|care|Les machines virtuelles perdraient le réseau ou l'USB.
virtualbox,virtualboxvm,vboxsvc|Machine virtuelle VirtualBox|care|La machine virtuelle s'éteindrait brutalement.
openvpnconnect,agent_ovpnconnect,ovpnhelper_service,openvpn|VPN OpenVPN|care|La connexion VPN serait coupée.
zerotier-one_x64,zerotier_desktop_ui|Réseau privé ZeroTier|care|La connexion à ton réseau ZeroTier serait coupée.
steam,steamservice,steamwebhelper|Plateforme de jeux Steam|care|Un jeu ou un téléchargement en cours pourrait s'arrêter.
epicgameslauncher,epicwebhelper|Plateforme Epic Games|care|Un téléchargement en cours s'arrêterait.
upc,ubisoftconnect,uplaywebcore|Plateforme Ubisoft Connect|care
wgc,wargaming.net game center|Plateforme Wargaming|care
discord|Discussion Discord|care|Un appel en cours serait coupé.
whatsapp,whatsapp.root|Messagerie WhatsApp|safe
telegram|Messagerie Telegram|safe
zoom|Visioconférence Zoom|care|Une réunion en cours serait coupée.
spotify|Musique Spotify|safe|La musique s'arrêterait.
spotifylauncher|Lance Spotify|safe
vlc|Lecteur vidéo VLC|safe
obs64|Enregistrement et diffusion OBS|care|Un enregistrement en cours serait perdu.
rainmeter|Widgets personnalisés sur le bureau (Rainmeter)|safe|Les widgets disparaîtraient jusqu'à la réouverture.
translucenttb|Rend la barre des tâches transparente|safe
nvcontainer,nvdisplay.container|Services de la carte graphique NVIDIA|avoid|Des réglages d'affichage ou de jeu cesseraient de marcher.
nvidia overlay,nvsphelper64,nvidia app,nvidia share|Application NVIDIA : captures et statistiques en jeu|safe|L'affichage et les captures en jeu s'arrêteraient.
igcc,igcctray,intelgraphicssoftware,intelgraphicssoftware.service,intelgraphicssoftware.service.graphics,presentmonservice|Réglages de la carte graphique Intel|safe|Le panneau de réglages ne serait plus disponible.
intelcphdcpsvc,intelaudioservice,intel_pie_service,jhi_service,igfxem|Composant Intel (vidéo protégée, son, sécurité)|avoid
ipf_uf,ipf_helper,ipfsvc,esif_uf|Gère la chaleur et l'énergie du processeur Intel|avoid|Le refroidissement serait moins bien géré.
rtkauduservice64,dax3api,ravbg64|Pilote et effets sonores (Realtek, Dolby)|avoid|Le son pourrait être dégradé ou coupé.
dchuservice,hkclipsvc,fnkey,controlcenter|Touches spéciales et réglages du PC portable|care|Les touches Fn ou les ventilateurs pourraient ne plus être gérés.
saclient|Compte Samsung|safe
7zfm,winrar|Ouvre les archives compressées|care|Une extraction en cours serait interrompue.
msiexec|Installe ou désinstalle un programme|avoid|Une installation interrompue peut laisser le programme inutilisable.
trustedinstaller,tiworker|Installe les mises à jour de Windows|avoid|Une mise à jour interrompue peut abîmer Windows.
lympha|Lympha (une autre fenêtre)|safe
"""

_DEFAULT_EFFECT = {
    SAFE: "Aucune conséquence importante : il se rouvrira si besoin.",
    CARE: "Le travail non enregistré dans ce programme serait perdu.",
    AVOID: "Windows ou un périphérique pourrait mal fonctionner jusqu'au redémarrage.",
    UNKNOWN: "Lympha ne connaît pas ce programme. Cherche son nom avant de le fermer, et enregistre ton travail.",
}


@dataclass(frozen=True)
class ProcessInfo:
    what: str
    advice: str = UNKNOWN
    effect: str = ""
    publisher: str = ""   # éditeur déclaré dans le fichier (non vérifié)
    known: bool = False   # vient de la liste de Lympha


def _parse() -> dict[str, ProcessInfo]:
    table = {}
    for line in _KNOWN.strip().splitlines():
        names, what, advice, *effect = line.split("|")
        info = ProcessInfo(what, advice, effect[0] if effect else _DEFAULT_EFFECT[advice], known=True)
        for name in names.split(","):
            if name in table:
                raise ValueError(f"processus décrit deux fois : {name}")
            table[name] = info
    return table


_TABLE = _parse()

_ver = ctypes.WinDLL("version")
_ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
_ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
_ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
_ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
                                ctypes.POINTER(wintypes.UINT)]


@lru_cache(maxsize=2048)
def file_details(path: str) -> tuple[str, str]:
    """(description, éditeur) inscrits dans l'exécutable, ou ("", "")."""
    if not path or path.startswith("\\\\"):  # jamais de lecture sur le réseau
        return "", ""
    size = _ver.GetFileVersionInfoSizeW(path, None)
    if not size:
        return "", ""
    data = ctypes.create_string_buffer(size)
    if not _ver.GetFileVersionInfoW(path, 0, size, data):
        return "", ""
    ptr, length = ctypes.c_void_p(), wintypes.UINT()

    def query(sub: str) -> bool:
        return bool(_ver.VerQueryValueW(data, sub, ctypes.byref(ptr), ctypes.byref(length)) and length.value)

    langs = []
    if query(r"\VarFileInfo\Translation"):
        raw = ctypes.string_at(ptr.value, length.value)
        langs = [f"{int.from_bytes(raw[i:i + 2], 'little'):04x}{int.from_bytes(raw[i + 2:i + 4], 'little'):04x}"
                 for i in range(0, len(raw) - 3, 4)]

    def text(field: str) -> str:
        for lang in [*langs, "040904b0", "040904e4", "000004b0"]:
            if query(rf"\StringFileInfo\{lang}\{field}"):
                value = " ".join(ctypes.wstring_at(ptr.value, length.value).split("\0", 1)[0].split())
                if value:
                    return value[:120]
        return ""

    return text("FileDescription") or text("ProductName"), text("CompanyName")


def describe(name: str, path: str = "", risk: int = 0) -> ProcessInfo:
    title, publisher = file_details(path)
    if risk >= RISK_DANGER:  # ne jamais prêter à un imitateur la description du vrai programme
        return ProcessInfo("Programme suspect : son nom ou son emplacement n'est pas normal", UNKNOWN,
                           "Le fermer est conseillé si tu ne l'as pas lancé toi-même.", publisher)
    stem = name.lower()
    stem = os.path.splitext(stem)[0] if stem.endswith(".exe") else stem
    info = _TABLE.get(stem)
    if info:
        return ProcessInfo(info.what, info.advice, info.effect, publisher, True)
    if title and title.lower() not in (stem, name.lower()):
        return ProcessInfo(title, UNKNOWN, _DEFAULT_EFFECT[UNKNOWN], publisher)
    if publisher:
        return ProcessInfo(f"Programme de {publisher}", UNKNOWN, _DEFAULT_EFFECT[UNKNOWN], publisher)
    return ProcessInfo("Programme inconnu de Lympha", UNKNOWN, _DEFAULT_EFFECT[UNKNOWN])
