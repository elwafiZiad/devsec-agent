"""Mesure les règles et les corrélations du projet sur les journaux réels complets.

python -m evaluation.reel.mesurer ssh administration web pots aws
Chaque partie écrit evaluation/reel/resultats/<partie>.json. Le code testé est celui de devsec/rules.py.
"""
import json
import re
import secrets
import sys
import time
from collections import Counter, defaultdict
from functools import partial
from multiprocessing import Pool
from pathlib import Path

from devsec import rules

from . import donnees

RESULTATS = Path(__file__).with_name("resultats")
CLE = {"pseudonym_key": secrets.token_hex(32)}  # Clé jetable : les pseudonymes ne servent qu'à regrouper.
INTRUS = "243.23.54.175"

# Chemins que seul un outil de sondage demande à ce serveur. Le modèle et R2 ne voient jamais ces chemins :
# ils ne connaissent que des volumes, des routes distinctes et des codes de réponse.
SONDAGE = re.compile(r"/\.(?:env|git|aws|vscode|ssh|svn|DS_Store|htpasswd|npmrc|docker)|phpunit|/boaform/|/geoserver|/actuator|/cgi-bin/"
                     r"|/telescope/requests|/_all_dbs|/server-status|/v2/_catalog|/ecp/|/owa/|/solr/|/containers/json|/sftp-config\.json"
                     r"|/login\.action|/_ignition|/hudson|nice%20ports|/debug/default/view|/remote/login|META-INF|WEB-INF|/@vite/|/@fs/"
                     r"|\.\./|%2e%2e|/etc/passwd|pearcmd|/SDK/webLanguage|/HNAP1|/manager/html|/jenkins|/druid/|/nacos/|/struts|/webui"
                     r"|/systembc|/teorema505|/wp-config", re.I)


def ecrire(partie, resultat):
    RESULTATS.mkdir(exist_ok=True)
    (RESULTATS / f"{partie}.json").write_text(json.dumps(resultat, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({partie: resultat}, ensure_ascii=False, indent=1)[:3500])


def ssh_fichier(nom):
    """Incidents R1 d'un journal, et adresses qu'une règle comptant par adresse seule aurait vues."""
    echecs, comptes, acceptees = [], Counter(), Counter()
    for e in donnees.lire_ssh(nom, CLE):
        if e["event_type"] == "auth.failure":
            echecs.append(e)
            comptes[e["source_ip"]] += 1
        elif e["event_type"] == "auth.success":
            acceptees[e["source_ip"]] += 1
    incidents = rules.episodes(donnees.lignes(echecs))
    par_adresse = rules.episodes(donnees.lignes({**e, "user_id": None} for e in echecs))
    return comptes, acceptees, [(i["key"][2], i["key"][3], len(i["evidence"])) for i in incidents], {i["key"][3] for i in par_adresse}


def ssh():
    """R1 sur 28 jours de connexions SSH : attaques vues, attaques manquées, alertes sur des adresses légitimes."""
    comptes, acceptees, incidents, par_adresse = Counter(), Counter(), [], set()
    with Pool(4) as groupe:
        for c, a, i, p in groupe.imap_unordered(ssh_fichier, donnees.SSH[::-1]):
            comptes += c
            acceptees += a
            incidents += i
            par_adresse |= p
    legitimes = set(acceptees) - {INTRUS}
    attaquants = {ip: n for ip, n in comptes.items() if ip not in legitimes}
    vues = {ip for _, ip, _ in incidents}
    ecrire("ssh", dict(
        echecs=sum(comptes.values()), adresses_en_echec=len(comptes), connexions_acceptees=sum(acceptees.values()),
        incidents_R1=len(incidents), couples_compte_adresse=len({i[:2] for i in incidents}),
        adresses_attaquantes=len(attaquants), adresses_attaquantes_vues=len(vues & set(attaquants)),
        part_adresses_vues=len(vues & set(attaquants)) / len(attaquants),
        part_tentatives_dans_une_alerte=sum(n for _, _, n in incidents) / sum(comptes.values()),
        part_tentatives_des_adresses_vues=sum(attaquants[ip] for ip in vues if ip in attaquants) / sum(attaquants.values()),
        adresses_avec_moins_de_5_essais=sum(n < 5 for n in attaquants.values()),
        variante_par_adresse_seule=dict(adresses_attaquantes_vues=len(par_adresse & set(attaquants)),
                                        adresses_legitimes_signalees=len(par_adresse & legitimes)),
        alertes_sur_adresses_legitimes=sum(ip in legitimes for _, ip, _ in incidents), adresses_legitimes=len(legitimes)))


def raconter(incident, lignes):
    parts = []
    for identifiant, _ in sorted(incident["evidence"].items(), key=lambda p: (p[1], p[0]))[:14]:
        e = json.loads(lignes[identifiant].payload)
        parts.append(f'{e["event_time"][11:19]} {e.get("operation") or e["event_type"]}')
    return dict(date=min(incident["evidence"].values()).strftime("%Y-%m-%d"), adresse=incident["key"][3],
                preuves=len(incident["evidence"]), suite=parts)


def administration():
    """R1, R3, C1, C2 et C3 sur seize mois du panneau d'administration et 28 jours du journal système."""
    evenements = list(donnees.lire_panneau())
    for nom in donnees.SSH:
        evenements += [e for e in donnees.lire_ssh(nom, CLE) if e["event_type"] != "auth.failure"]
    toutes = donnees.lignes(evenements)
    par_id = {ligne.id: ligne for ligne in toutes}
    choisir = lambda *types: [ligne for ligne in toutes if ligne.event_type in types]
    droits = rules.RIGHTS + rules.PRIVILEGED
    trouves = {
        "R1": rules.episodes(choisir("auth.failure")),
        "R3": rules.privilege_episodes(choisir(*droits), ()),
        "C1": rules.session_incidents(choisir("auth.failure", "auth.success", *droits)),
        "C2": rules.reconnaissance_incidents(choisir("auth.success", "http.access", *droits)),
        "C3": rules.privilege_sequences(choisir("auth.success", *droits), (), None)}
    types = Counter(ligne.event_type for ligne in toutes)
    ecrire("administration", dict(
        periode=[toutes[0].event_time[:10], toutes[-1].event_time[:10]], evenements=dict(types),
        **{regle: dict(incidents=len(liste), sur_l_intrusion=sum(i["key"][3] == INTRUS for i in liste),
                       hors_intrusion=sum(i["key"][3] != INTRUS for i in liste)) for regle, liste in trouves.items()},
        detail={regle: [raconter(i, par_id) for i in trouves[regle]] for regle in ("R1", "C1", "C3")}
               | {"R3": [raconter(i, par_id) for i in trouves["R3"] if i["key"][3] == INTRUS]}))


def web_fichier(chemin):
    return list(donnees.lire_web(chemin))


def fenetres(evenements):
    """Fenêtres d'une minute par adresse, comme devsec/anomalies.py, avec l'étiquette de sondage par contenu."""
    groupes = {}
    for e in evenements:
        g = groupes.setdefault((e["event_time"][:16], e["source_ip"]), [0, set(), 0, 0])
        g[0] += 1
        g[1].add(e["path"])
        g[2] += 400 <= e["status_code"] < 600
        g[3] += bool(SONDAGE.search(e["path"]))
    return {cle: (n, len(routes), erreurs, sondages) for cle, (n, routes, erreurs, sondages) in groupes.items()}


def web():
    """R2 et le modèle, seuls puis ensemble, sur les sites du serveur."""
    import pandas as pd
    from devsec.anomalies import FEATURES, VERSION, load_model
    fichiers = sorted(donnees.fichiers_web(), key=lambda c: -c.stat().st_size)
    evenements = []
    with Pool(4) as groupe:
        for lus in groupe.imap_unordered(web_fichier, fichiers):
            evenements += lus
    incidents = rules.http_episodes(donnees.lignes(evenements))
    par_r2 = {(quand.isoformat()[:16], i["key"][3]) for i in incidents for quand in i["evidence"].values()}
    f = fenetres(evenements)
    cles = list(f)
    marges = load_model().decision_function(pd.DataFrame([f[c][:3] for c in cles], columns=FEATURES))
    par_modele = {c for c, marge in zip(cles, marges) if marge < 0}
    sondees = {c for c in cles if f[c][3]}

    def bilan(signalees, unite):
        vraies, dites = {unite(c) for c in sondees}, {unite(c) for c in signalees}
        return dict(vus=len(vraies & dites), total=len(vraies), part=round(len(vraies & dites) / len(vraies), 4),
                    autres_signalees=len(dites - vraies))
    methodes = {"R2 seule": par_r2, "modèle seul": par_modele, "ensemble": par_r2 | par_modele}
    ecrire("web", dict(
        modele=VERSION, requetes=len(evenements), adresses=len({c[1] for c in cles}), fenetres=len(cles),
        periode=[min(cles)[0], max(cles)[0]], incidents_R2=len(incidents), adresses_R2=len({i["key"][3] for i in incidents}),
        incidents_R2_avec_sondage=sum(any((q.isoformat()[:16], i["key"][3]) in sondees for q in i["evidence"].values()) for i in incidents),
        fenetres_de_sondage={nom: bilan(s, lambda c: c) for nom, s in methodes.items()},
        adresses_par_jour_avec_sondage={nom: bilan(s, lambda c: (c[0][:10], c[1])) for nom, s in methodes.items()}))


def pots():
    """R1 et C1 sur une journée complète de 160 pots de miel SSH, où toute connexion est une attaque."""
    toutes = donnees.lignes(donnees.lire_pots(CLE))
    types = Counter(ligne.event_type for ligne in toutes)
    connexions, commandes = {}, set()
    for ligne in toutes:
        e = json.loads(ligne.payload)
        if ligne.event_type == "auth.success":
            connexions[e["session_id"]] = e["source_ip"]
        elif ligne.event_type == "session.command":
            commandes.add(e["session_id"])
    r1 = rules.episodes([ligne for ligne in toutes if ligne.event_type == "auth.failure"])
    c1 = rules.session_incidents(toutes)
    actives = commandes & set(connexions)
    ecrire("pots", dict(periode=[toutes[0].event_time, toutes[-1].event_time], evenements=dict(types),
                        pots=len({ligne.service for ligne in toutes}), sessions_ouvertes=len(connexions),
                        sessions_avec_commande=len(actives), adresses_avec_commande=len({connexions[s] for s in actives}),
                        incidents_R1=len(r1), adresses_R1=len({i["key"][3] for i in r1}),
                        incidents_C1=len(c1), adresses_C1=len({i["key"][3] for i in c1}),
                        part_des_sessions_actives_vues_par_C1=len(c1) / len(actives)))


def aws_noms(membre):
    noms, appels = defaultdict(set), 0
    for e in donnees.lire_aws(membre, CLE):
        noms[e["user_id"], e["source_ip"]].add(e["api"])
        appels += 1
    return noms, appels


def aws_appels(membre, gardes):
    return [e for e in donnees.lire_aws(membre, CLE) if (e["user_id"], e["source_ip"]) in gardes]


def aws():
    """R2 et C2 sur les appels d'API de flaws.cloud, un compte AWS volontairement vulnérable et vraiment attaqué."""
    noms, total, evenements = defaultdict(set), 0, []
    with Pool(4) as groupe:
        for lus, appels in groupe.imap_unordered(aws_noms, donnees.membres_aws()):
            total += appels
            for cle, valeurs in lus.items():
                noms[cle] |= valeurs
        # Sans 20 appels de noms différents, la règle ne peut pas se déclencher : inutile de la dérouler.
        gardes = {cle for cle, valeurs in noms.items() if len(valeurs) >= 20}
        for lus in groupe.imap_unordered(partial(aws_appels, gardes=gardes), donnees.membres_aws()):
            evenements += lus
    toutes = donnees.lignes(evenements)
    r2, c2 = rules.http_episodes(toutes), rules.reconnaissance_incidents(toutes)
    par_id = {ligne.id: ligne for ligne in toutes}
    acces = Counter(json.loads(par_id[i].payload)["api"] for incident in c2 for i in incident["evidence"]
                    if json.loads(par_id[i].payload)["sensitive"] and json.loads(par_id[i].payload)["result"] == "allowed")
    ecrire("aws", dict(appels=total, identites_et_adresses=len(noms), explorables=len(gardes),
                       periode=[toutes[0].event_time, toutes[-1].event_time],
                       incidents_R2=len(r2), couples_R2=len({i["key"] for i in r2}),
                       incidents_C2=len(c2), couples_C2=len({i["key"] for i in c2}),
                       acces_sensibles=dict(acces.most_common(12))))


PARTIES = dict(ssh=ssh, administration=administration, web=web, pots=pots, aws=aws)
if __name__ == "__main__":
    for partie in sys.argv[1:] or PARTIES:
        debut = time.time()
        PARTIES[partie]()
        print(f"{partie} : {time.time() - debut:.0f} s", flush=True)
