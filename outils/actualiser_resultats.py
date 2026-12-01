"""
Actualise un dossier de résultats existant (ex. resultats_finaux/ ou output/) avec :
  - la cartographie complète des relations (relations.json)
  - le filtrage des bulletins hors-éditeur et la confirmation OS par Zeek (vulnerabilites.json)
  - la base de connaissances consolidée des CVE (base_connaissances_cve.json)
  - le contrôle complet anti-hallucination et les 5 axes de remédiation (remediation.json, rapport.md)
sans modifier les rôles classés ni la formule ou les scores de risque d'origine.

Utilisation :
    python outils/actualiser_resultats.py resultats_finaux
"""

import json
import sys
from pathlib import Path

import networkx as nx
import pandas as pd

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

import config
from agents import decouverte, remediation, risque, vulnerabilites


def actualiser(dossier: Path) -> None:
    dossier = Path(dossier)
    inventaire = json.loads((dossier / "inventaire.json").read_text(encoding="utf-8"))
    comptes = json.loads((dossier / "comptes.json").read_text(encoding="utf-8"))
    vulns = json.loads((dossier / "vulnerabilites.json").read_text(encoding="utf-8"))
    anciens_risques = json.loads((dossier / "risques.json").read_text(encoding="utf-8"))
    ancienne_remed = {p["ip"]: p for p in json.loads((dossier / "remediation.json").read_text(encoding="utf-8"))}

    # 1. Générer relations.json sans modifier inventaire.json ni actifs_classes.json
    df_dep = pd.read_csv(dossier / "dependances.csv")
    graphe = nx.DiGraph()
    for _, lig in df_dep.iterrows():
        graphe.add_edge(str(lig["source"]), str(lig["target"]), poids=int(lig["poids"]))
    relations = decouverte.construire_relations(inventaire, comptes, graphe)
    (dossier / "relations.json").write_text(json.dumps(relations, indent=2, ensure_ascii=False), encoding="utf-8")

    # 2. Nettoyer les bulletins hors-éditeur et confirmer les OS Zeek dans vulnerabilites.json
    declare = vulnerabilites.charger_inventaire_declare()
    for v in vulns:
        sources_zeek = {l["cpe"]: l["source"] for l in vulnerabilites.logiciels_de(v, declare)}
        editeur_os = vulnerabilites.editeur_systeme(v["logiciels_analyses"])
        domaines_autres = tuple(
            dom for ed, doms in config.DOMAINES_EDITEURS_SYSTEME.items()
            if editeur_os in config.DOMAINES_EDITEURS_SYSTEME and ed != editeur_os for dom in doms
        )
        for l in v["logiciels_analyses"]:
            if l["cpe"] in sources_zeek:
                l["source"] = sources_zeek[l["cpe"]]
            if domaines_autres:
                for liste_cves in (l.get("cves_prioritaires", []), l.get("cves_kev", [])):
                    for c in liste_cves:
                        c["bulletins"] = [b for b in c.get("bulletins", [])
                                          if not any(d in b.get("url", "").lower() for d in domaines_autres)]
    (dossier / "vulnerabilites.json").write_text(json.dumps(vulns, indent=2, ensure_ascii=False), encoding="utf-8")

    # 3. Pré-remplir le cache EPSS et lancer l'agent 4 (scores d'origine + base_connaissances_cve.json)
    cache_epss = config.DOSSIER_CACHE / "epss.json"
    cache_epss.parent.mkdir(parents=True, exist_ok=True)
    epss_connus = json.loads(cache_epss.read_text(encoding="utf-8")) if cache_epss.exists() else {}
    for ar in anciens_risques:
        for c in ar["risque"].get("cves_a_traiter", []):
            if "epss" in c:
                epss_connus[c["id"]] = c["epss"]
    cache_epss.write_text(json.dumps(epss_connus), encoding="utf-8")

    nouveaux_risques = risque.executer(dossier)

    # 4. Actualiser remediation.json et rapport.md en conservant les plans LLM existants vérifiés
    ecarts = json.loads((dossier / "ecarts_inventaire.json").read_text(encoding="utf-8"))
    balayages = json.loads((dossier / "balayages.json").read_text(encoding="utf-8"))
    base_cve = json.loads((dossier / "base_connaissances_cve.json").read_text(encoding="utf-8"))

    plans = []
    for actif in nouveaux_risques:
        ip = actif["ip"]
        recos = remediation.recommandations_par_regles(actif)
        connues = {c["id"] for c in actif["risque"]["cves_a_traiter"] + actif.get("cves_kev", [])}
        bulletins_connus = set(remediation.ids_bulletins(actif["risque"]["cves_a_traiter"] + actif.get("cves_kev", [])))

        ancien = ancienne_remed.get(ip)
        if ancien and ancien.get("methode") == "règles + LLM":
            plan = remediation.valider_plan(ancien["plan"])
            retirees = remediation.verifier_cves(plan, connues, bulletins_connus)
            methode = "règles + LLM"
        else:
            plan = remediation.plan_par_regles(actif, recos)
            retirees = []
            methode = "règles"

        r = actif["risque"]
        plans.append({
            "ip": ip, "role": actif["role"], "niveau": r["niveau"], "score": r["score"],
            "raisons": r["raisons"], "compromission_probable": r.get("compromission_probable", False),
            "recommandations_regles": recos, "plan": plan, "methode": methode, "cves_retirees": retirees,
            "cves_kev": actif.get("cves_kev", []),
        })

    (dossier / "remediation.json").write_text(json.dumps(plans, indent=2, ensure_ascii=False), encoding="utf-8")
    remediation.ecrire_rapport(plans, ecarts, balayages, dossier / "rapport.md", base_cve=base_cve)
    print(f"\n[Actualisation] Dossier mis à jour : {dossier}")


if __name__ == "__main__":
    cible = Path(sys.argv[1]) if len(sys.argv) > 1 else config.RACINE / "resultats_finaux"
    actualiser(cible)
