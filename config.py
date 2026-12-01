"""
Configuration commune à tous les agents.

Pourquoi un fichier à part : si un chemin ou un réglage change,
on le modifie ici une seule fois, et tous les agents suivent.
"""

from pathlib import Path

# Dossier racine du projet (le dossier qui contient ce fichier)
RACINE = Path(__file__).resolve().parent

# Réseau interne de la victime dans CICIDS2017.
# Toute IP dans ce réseau est un "actif" de l'organisation.
# Les autres IP sont des machines externes (Internet, attaquants).
RESEAU_INTERNE = "192.168.10.0/24"

# Où se trouvent les données d'entrée
DOSSIER_ZEEK = RACINE / "data" / "zeek"   # sorties de Zeek (conn.log, software.log, ...)
DOSSIER_CSV = RACINE / "data" / "csv"     # CSV "TrafficLabelling" de CICIDS2017

# Où les agents écrivent leurs résultats
DOSSIER_SORTIE = RACINE / "output"

# Ports qui donnent un indice sur le rôle d'une machine.
# Ce ne sont que des indices : c'est l'agent de classification (agent 2)
# qui décidera du rôle final.
PORTS_INDICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "Web (HTTP)",
    88: "Kerberos (Active Directory)",
    135: "RPC Windows",
    139: "NetBIOS / partage Windows",
    389: "LDAP (Active Directory)",
    443: "Web (HTTPS)",
    445: "SMB (partage Windows)",
    636: "LDAPS (Active Directory)",
    1433: "Base de données SQL Server",
    3306: "Base de données MySQL",
    3389: "Bureau à distance (RDP)",
    5432: "Base de données PostgreSQL",
    8080: "Web (HTTP alternatif)",
}

# Ports temporaires (plage "éphémère") : le système les ouvre pour une seule
# connexion, ce ne sont pas des services. Linux commence à 32768, Windows à 49152.
# On prend la plus basse pour couvrir les deux.
PORT_EPHEMERE_MIN = 32768

# Détection des balayages de ports : si une machine touche au moins ce nombre
# de ports différents sur une même destination, c'est un scan, pas un usage normal.
SEUIL_BALAYAGE = 100

# Les ports en dessous de 1024 sont réservés aux services (80, 443, 53...).
# Un client ne part jamais d'un de ces ports : ça sert à repérer les flux
# que les CSV de CICIDS2017 ont enregistrés à l'envers.
PORT_SERVICE_RESERVE_MAX = 1024

# Un port doit être utilisé au moins ce nombre de fois pour compter comme service.
# En dessous, c'est presque toujours un résidu de scan ou un flux mal orienté.
MIN_CONNEXIONS_SERVICE = 5

# Un service est utilisé par au moins ce nombre de machines différentes.
# Une seule machine qui parle à une autre sur un port, ce n'est pas un service rendu au réseau.
MIN_CLIENTS_SERVICE = 2

# Exception : un seul client mais au moins ce nombre de connexions = service dédié.
# Exemple : le contrôleur de domaine transmet toutes ses requêtes DNS à la passerelle.
SEUIL_SERVICE_DEDIE = 500

# ---------------------------------------------------------------------------
# Agent 3 : vulnérabilités
# ---------------------------------------------------------------------------
# Inventaire déclaré de l'organisation (systèmes et logiciels installés)
INVENTAIRE_DECLARE = RACINE / "data" / "inventaire_declare.json"

# Cache des réponses NVD et KEV : on ne refait pas les mêmes appels à chaque lancement
DOSSIER_CACHE = RACINE / "cache"

# API officielles (gratuites)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Clé NVD facultative (gratuite) : 50 requêtes par 30 s au lieu de 5.
NVD_VARIABLE_CLE = "NVD_API_KEY"

# Date de la capture du trafic (jeudi de CICIDS2017).
# Si True, on ne garde que les CVE publiées avant cette date : on se place
# dans la situation de l'organisation à ce moment-là.
DATE_CAPTURE = "2017-07-06"
SEULEMENT_CVE_CONNUES_A_LA_CAPTURE = True

# Pour un système d'exploitation, la NVD rattache aussi les failles de logiciels
# optionnels distribués avec lui (Java, Firefox, Tomcat...), qui ne sont pas
# forcément installés. Si True, on ne garde que les failles du système lui-même.
GARDER_SEULEMENT_PAQUETS_DE_BASE = True

# Éditeurs de distributions : la NVD les liste comme "vulnérables" pour dire
# "ce logiciel est livré par cette distribution". Ils ne désignent pas le produit fautif.
EDITEURS_DISTRIBUTIONS = {"canonical", "debian", "redhat", "fedoraproject",
                          "opensuse", "suse", "novell"}
# Distributions dont l'éditeur publie aussi d'autres logiciels (ex. Oracle) :
# on les reconnaît au couple "éditeur produit".
PRODUITS_DISTRIBUTIONS = {"oracle linux", "redhat enterprise_linux", "debian debian_linux"}

# Paquets présents sur toute installation Linux (base du système)
PAQUETS_DE_BASE_LINUX = {
    "linux_kernel", "bash", "glibc", "openssl", "sudo", "systemd", "util-linux",
    "coreutils", "shadow", "pam", "linux-pam", "polkit", "dbus", "openssh",
    "ntp", "apt", "dpkg", "libc", "gnutls", "libgcrypt", "zlib", "expat",
    "libxml2", "curl", "libcurl", "wget", "tar", "gzip", "bzip2", "xz", "procps",
    "cron", "rsyslog", "nss", "eglibc",
}

# Bulletins que la NVD ne cite pas. Depuis 2017, Microsoft renvoie vers son guide des mises
# à jour au lieu des bulletins MSxx-xxx. MS17-010 (14 mars 2017, EternalBlue et WannaCry)
# corrige CVE-2017-0143 à CVE-2017-0148 : on l'ajoute pour que l'administrateur le reconnaisse.
BULLETINS_COMPLEMENTAIRES = {
    "MS17-010": {
        "cves": ["CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145",
                 "CVE-2017-0146", "CVE-2017-0147", "CVE-2017-0148"],
        "url": "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2017/ms17-010",
    },
}

# Logiciels clients vus par Zeek (en-têtes des navigateurs) : ils ont aussi des failles,
# exploitées quand l'utilisateur visite un site piégé.
CPE_CLIENTS_ZEEK = {
    "Firefox": "cpe:2.3:a:mozilla:firefox",
    "Safari": "cpe:2.3:a:apple:safari",
}

# Outils de balayage ou d'attaque : vus dans le trafic d'une machine interne,
# ils indiquent qu'elle est probablement compromise (ou utilisée par un attaquant).
OUTILS_OFFENSIFS = ["nmap", "masscan", "zmap", "zgrab", "nikto", "sqlmap", "hydra", "medusa",
                    "metasploit", "dirbuster", "gobuster", "wpscan", "acunetix"]

# Nombre de CVE détaillées par logiciel dans le fichier de sortie (les plus graves)
NB_CVE_DETAILLEES = 10

# Logiciels vus par Zeek : correspondance nom -> CPE (début du nom normalisé NVD)
CPE_LOGICIELS_ZEEK = {
    "Apache": "cpe:2.3:a:apache:http_server",
    "nginx": "cpe:2.3:a:f5:nginx",
    "OpenSSH": "cpe:2.3:a:openbsd:openssh",
    "Microsoft-IIS": "cpe:2.3:a:microsoft:internet_information_services",
    "vsftpd": "cpe:2.3:a:vsftpd_project:vsftpd",
    "ProFTPD": "cpe:2.3:a:proftpd:proftpd",
}

# Domaines propres aux bulletins d'un éditeur de système : évite d'attacher un lien Apple
# à une machine Ubuntu ou Windows quand la NVD ne fournit pas d'identifiant normalisé.
DOMAINES_EDITEURS_SYSTEME = {
    "microsoft": ("microsoft.com",),
    "canonical": ("ubuntu.com", "launchpad.net"),
    "debian": ("debian.org",),
    "redhat": ("redhat.com",),
    "apple": ("apple.com",),
}

# ---------------------------------------------------------------------------
# Agent 4 : risque
# ---------------------------------------------------------------------------
# Probabilité d'exploitation des CVE (base EPSS de FIRST, gratuite, sans clé)
EPSS_URL = "https://api.first.org/data/v1/epss"

# Accessibilité d'une faille selon son vecteur d'attaque et l'exposition du logiciel
ACCES_INTERNET = 1.0   # exploitable à distance, logiciel utilisé depuis Internet
ACCES_INTERNE = 0.7    # exploitable à distance, depuis le réseau interne seulement
ACCES_LOCAL = 0.4      # l'attaquant doit déjà être sur la machine

# Seuils des niveaux de risque (score de 0 à 100)
SEUILS_RISQUE = [(50, "Critique"), (30, "Élevé"), (15, "Moyen"), (0, "Faible")]

# Nombre de CVE à traiter en priorité, par actif
NB_CVE_A_TRAITER = 5

# ---------------------------------------------------------------------------
# Agent 5 : remédiation
# ---------------------------------------------------------------------------
# Fin du support (plus de correctifs de sécurité). Dates publiées par Microsoft et Canonical.
# Un système dont le support est fini à la date de la capture doit être remplacé.
FIN_DE_SUPPORT = {
    "cpe:2.3:o:microsoft:windows_vista": "2017-04-11",
    "cpe:2.3:o:canonical:ubuntu_linux:12.04": "2017-04-28",
    "cpe:2.3:o:microsoft:windows_7": "2020-01-14",
    "cpe:2.3:o:canonical:ubuntu_linux:14.04": "2019-04-30",
    "cpe:2.3:o:canonical:ubuntu_linux:16.04": "2021-04-30",
    "cpe:2.3:o:microsoft:windows_8.1": "2023-01-10",
    # Apple n'annonce pas de date. Dernière mise à jour de sécurité du système en juin 2011 (Computerworld).
    "cpe:2.3:o:apple:mac_os_x:10.5": "2011-06",
}

# Date de sortie de certains systèmes. Une faille publiée AVANT la sortie est déjà corrigée
# dans le système livré : on l'écarte. Exemple : la NVD associe à Windows 10 des failles de
# Flash de janvier 2015, alors que Windows 10 est sorti en juillet 2015 avec un Flash corrigé.
SORTIE_SYSTEME = {
    "cpe:2.3:o:microsoft:windows_10": "2015-07-29",
    "cpe:2.3:o:microsoft:windows_server_2016": "2016-10-12",
}

# Ports qui ne devraient pas être ouverts à tout Internet (administration, transfert de fichiers)
PORTS_SENSIBLES = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 3389: "Bureau à distance (RDP)",
                   1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL"}

# Pause entre deux appels au LLM (l'offre gratuite de Groq limite les jetons par minute)
PAUSE_LLM = 10  # secondes entre deux machines : la version gratuite de Groq limite les jetons par minute

# ---------------------------------------------------------------------------
# LLM (agents 2 et 5)
# ---------------------------------------------------------------------------
# Groq et Ollama utilisent le même format que l'API OpenAI : on passe de l'un
# à l'autre en changeant seulement ces 3 lignes.

# Option 1 : Groq (gratuit, en ligne). La clé se met dans la variable GROQ_API_KEY.
LLM_URL = "https://api.groq.com/openai/v1"
LLM_MODELE = "openai/gpt-oss-120b"
LLM_VARIABLE_CLE = "GROQ_API_KEY"

# Option 2 : Ollama (gratuit, local). Décommenter ces 3 lignes et commenter celles du dessus.
# LLM_URL = "http://localhost:11434/v1"
# LLM_MODELE = "qwen2.5:3b"
# LLM_VARIABLE_CLE = None

# Rôles possibles pour un actif. Une liste fixe évite que le LLM invente
# un nom différent à chaque fois, ce qui rendrait les résultats impossibles à comparer.
ROLES_ACTIFS = [
    "Contrôleur de domaine",
    "Serveur web",
    "Serveur de base de données",
    "Serveur DNS",
    "Serveur de fichiers",
    "Serveur d'administration (SSH)",
    "Équipement réseau (pare-feu, routeur)",
    "Poste de travail",
    "Inconnu",
]