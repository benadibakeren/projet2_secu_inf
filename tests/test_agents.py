"""
Tests automatisés des corrections conservées (points 4, 5 et 6) et de la non-régression
de la classification et du calcul de risque d'origine.

Exécution :
    pytest -v
"""

import json
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

import config
from agents import classification, decouverte, remediation, risque, vulnerabilites
from outils import creer_exemple


def test_agent1_decouverte_et_relations(tmp_path: Path, monkeypatch):
    """Vérifie la découverte Zeek complète et la génération de relations.json (point 6)."""
    dossier_zeek = tmp_path / "zeek"
    dossier_sortie = tmp_path / "output"
    monkeypatch.setattr(creer_exemple, "DOSSIER", dossier_zeek)
    creer_exemple.main()

    inventaire = decouverte.executer(dossier_zeek=dossier_zeek, csvs=[], dossier_sortie=dossier_sortie)
    par_ip = {a["ip"]: a for a in inventaire}

    assert "192.168.10.50" in par_ip
    assert "192.168.10.8" in par_ip
    assert "Nmap" in par_ip["192.168.10.8"]["outils_offensifs"]

    relations = json.loads((dossier_sortie / "relations.json").read_text(encoding="utf-8"))
    types_relations = {r["relation"] for r in relations}
    assert {"ouvre_session_sur", "s_authentifie_aupres_de", "expose_service", "communique_avec"} <= types_relations


def test_classification_et_risque_origine_conserves():
    """Vérifie que les règles de classification et la formule de risque d'origine sont inchangées."""
    inventaire_cicids = json.loads((config.RACINE / "resultats_finaux" / "inventaire.json").read_text(encoding="utf-8"))
    par_ip = {a["ip"]: classification.classer_par_regles(classification.fiche_resumee(a))["role"]
              for a in inventaire_cicids}
    # 192.168.10.51 reste "Poste de travail" comme dans la version d'origine (13/14)
    assert par_ip["192.168.10.51"] == "Poste de travail"
    assert par_ip["192.168.10.3"] == "Contrôleur de domaine"
    assert par_ip["192.168.10.50"] == "Serveur web"

    # Formule de risque d'origine : 100 * criticité/5 * pire_menace
    actif_test = {
        "ip": "192.168.10.9",
        "classification": {"role": "Poste de travail", "criticite": 2, "justification": "test"},
        "ports_ouverts": [],
        "logiciels_analyses": [{
            "nom": "Windows 7 SP1", "cpe": "cpe:2.3:o:microsoft:windows_7:-:sp1",
            "source": "test", "expose_internet": False,
            "cves_prioritaires": [{
                "id": "CVE-2014-1776", "score": 9.8, "vecteur": "NETWORK",
                "dans_kev": True, "rancongiciel": False, "description": "test",
            }],
            "cves_kev": [],
        }],
        "resume_vulnerabilites": {"nb_cve": 535, "nb_critiques": 131, "nb_kev": 70, "logiciels_connus": True},
    }
    res = risque.evaluer_actif(actif_test, {}, {})
    assert res["risque"]["score"] == 27.4
    assert res["risque"]["niveau"] == "Moyen"


def test_point5_filtrage_bulletins_et_fingerprinting_zeek():
    """Vérifie le filtrage des liens Apple sur Ubuntu et la reconnaissance OS dans Zeek."""
    cve_exemple = {
        "id": "CVE-2016-9999",
        "references": [
            {"url": "http://www.ubuntu.com/usn/USN-2994-1", "tags": ["Vendor Advisory"]},
            {"url": "http://lists.apple.com/archives/security-announce/2016/Mar/msg00000.html", "tags": ["Vendor Advisory"]},
            {"url": "https://httpd.apache.org/security/vulnerabilities_24.html", "tags": ["Vendor Advisory"]},
        ],
    }
    bulletins = vulnerabilites.bulletins_securite(cve_exemple, editeur_os="canonical")
    urls = [b["url"] for b in bulletins]
    assert "http://www.ubuntu.com/usn/USN-2994-1" in urls
    assert not any("apple.com" in u for u in urls)

    inventaire_cicids = json.loads((config.RACINE / "resultats_finaux" / "inventaire.json").read_text(encoding="utf-8"))
    declare = vulnerabilites.charger_inventaire_declare()
    par_ip = {a["ip"]: a for a in inventaire_cicids}

    win7 = vulnerabilites.logiciels_de(par_ip["192.168.10.9"], declare)
    os_win7 = next(l for l in win7 if l["cpe"].startswith("cpe:2.3:o:microsoft:windows_7"))
    assert "confirmé par le trafic (Zeek)" in os_win7["source"]

    ub16 = vulnerabilites.logiciels_de(par_ip["192.168.10.50"], declare)
    os_ub16 = next(l for l in ub16 if l["cpe"].startswith("cpe:2.3:o:canonical:ubuntu_linux:16.04"))
    assert "confirmé par le trafic (Zeek)" in os_ub16["source"]


def test_point6_base_connaissances_cve():
    """Vérifie la consolidation sans doublons de la base de connaissances CVE."""
    vulns = json.loads((config.RACINE / "resultats_finaux" / "vulnerabilites.json").read_text(encoding="utf-8"))
    base = vulnerabilites.construire_base_connaissances(vulns)
    ids = [c["id"] for c in base]
    assert len(ids) == len(set(ids))
    assert "CVE-2017-0143" in ids


def test_point4_et_6_garde_fou_complet_et_5_axes_remediation():
    """Vérifie que verifier_cves filtre resume/action/justification et nettoie les extrapolations."""
    plan = remediation.valider_plan({
        "resume": "Faille critique CVE-2099-9999 détectée (bulletin MS99-999).",
        "actions": [{
            "priorite": "immédiate",
            "action": "Corriger CVE-2017-0143 via MS17-010.",
            "justification": "La machine a probablement compromis d'autres postes via CVE-2099-1111 et USN-9999-1.",
            "cves": ["CVE-2017-0143", "CVE-2099-1111"],
        }],
    })
    retirees = remediation.verifier_cves(plan, {"CVE-2017-0143"}, {"MS17-010"})

    assert {"CVE-2099-9999", "CVE-2099-1111", "MS99-999", "USN-9999-1"} <= set(retirees)
    assert "CVE-2099-9999" not in plan["resume"]
    assert "CVE-2099-1111" not in plan["actions"][0]["justification"]
    assert "probablement compromis d'autres postes" not in plan["actions"][0]["justification"]
    assert "a balayé d'autres machines" in plan["actions"][0]["justification"]


def test_dashboard_streamlit_sans_erreur():
    """Vérifie que les 7 onglets du tableau de bord Streamlit se chargent sans aucune exception."""
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(RACINE / "dashboard.py"), default_timeout=30)
    at.run()
    assert not at.exception, f"Erreur dans dashboard.py : {at.exception}"
