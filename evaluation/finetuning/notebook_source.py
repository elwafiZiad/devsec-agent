# %% [markdown]
# # DevSec · Fine-tuning d'un petit modèle de texte sur de vrais échecs de CI
#
# On part de DistilRoBERTa, un petit modèle de langage pré-entraîné (82 millions de paramètres, licence
# Apache 2.0), et on l'affine deux fois sur de **vrais journaux déjà annotés par des chercheurs** :
#
# | Partie | Question | Données réelles | Référence comparée |
# |---|---|---|---|
# | A | **Où** est l'erreur dans le journal ? | LogChunks, 797 journaux Travis CI de 80 dépôts, passage de l'erreur marqué à la main, CC BY 4.0, [10.5281/zenodo.3632351](https://doi.org/10.5281/zenodo.3632351) | dernière ligne d'erreur, puis TF-IDF |
# | B | **De quel type** est l'erreur ? | Figshare v3, 350 échecs GitHub Actions étiquetés par deux auteurs, [10.6084/m9.figshare.31141711.v3](https://doi.org/10.6084/m9.figshare.31141711.v3) | TF-IDF du projet |
#
# Aucune donnée synthétique. Un dépôt n'est jamais à la fois dans l'entraînement et dans le test, et les
# réglages sont fixés avant de regarder les résultats.
#
# ### Avant de lancer
# - **Sur Kaggle** : importer ce fichier (*File → Import Notebook*), puis choisir **GPU T4 x2** comme accélérateur
#   et activer **Internet**. Lancer avec *Save Version → Save & Run All* : on peut fermer l'onglet pendant le calcul.
#   À la fin, ouvrir cette version et télécharger `devsec_ci_modele.zip` dans l'onglet *Output*.
# - **Sur un PC avec une carte NVIDIA** (6 Go suffisent, les lots s'adaptent) : installer PyTorch avec CUDA,
#   puis `pip install transformers scikit-learn matplotlib onnx onnxruntime onnxscript jupyter`, et tout exécuter.
#
# Durée estimée : autour d'une heure sur une carte T4. L'archive obtenue se décompresse dans le dossier `.local` de DevSec.

# %%
ESSAI = False          # True : version réduite, pour vérifier que tout s'exécute (scores sans valeur)
MODELE = "distilbert/distilroberta-base"
GRAINE = 42
PLIS = 5
LONGUEUR = 512         # jetons lus à la fois
LOT = 16               # taille de lot effective
TAUX = 3e-5
EPOQUES_ENDROIT = 4    # partie A
EPOQUES_FAMILLE = 8    # partie B
LIGNES_MAX = 4000      # partie A : on lit les 4 000 dernières lignes non vides du journal
JOBS_MAX = 4           # partie B : journaux de jobs utilisés par exécution

# %%
if ESSAI:
    PLIS, LONGUEUR, LIGNES_MAX, JOBS_MAX, EPOQUES_ENDROIT, EPOQUES_FAMILLE = 2, 96, 150, 1, 1, 1

import csv
import hashlib
import json
import math
import os
import platform
import random
import re
import subprocess
import sys
import time
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree import ElementTree

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
for paquet in ("onnx", "onnxruntime", "onnxscript"):
    try:
        __import__(paquet)
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", paquet], check=True)

import matplotlib.pyplot as plt
import numpy as np
import sklearn
import torch
import transformers
from sklearn.feature_extraction.text import HashingVectorizer, TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, recall_score
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import FeatureUnion, make_pipeline
from sklearn.svm import LinearSVC
from transformers import AutoModelForSequenceClassification, AutoModelForTokenClassification, AutoTokenizer

transformers.logging.set_verbosity_error()
DEBUT = time.time()
APPAREIL = "cuda" if torch.cuda.is_available() else "cpu"
TRAVAIL = Path("/kaggle/working") if Path("/kaggle/working").exists() else Path.cwd()
MEMOIRE = torch.cuda.get_device_properties(0).total_memory / 1e9 if APPAREIL == "cuda" else 0
if APPAREIL == "cuda":
    try:
        (torch.ones(8, 8, device="cuda") @ torch.ones(8, 8, device="cuda")).sum().item()
    except RuntimeError as erreur:
        raise SystemExit("PyTorch ne sait pas utiliser cette carte. Sur Kaggle, choisir « GPU T4 x2 » dans Settings.") from erreur
# Une carte de moins de 10 Go traite deux demi-lots par pas : le calcul est le même, la mémoire est divisée.
FRACTIONS = 1 if APPAREIL == "cpu" or MEMOIRE > 10 else 2
print("Python", platform.python_version(), "· torch", torch.__version__, "· transformers", transformers.__version__)
print("Appareil :", f"{torch.cuda.get_device_name(0)}, {MEMOIRE:.0f} Go, lots de {LOT // FRACTIONS}" if APPAREIL == "cuda"
      else "processeur, sans GPU. L'entraînement complet prendrait des heures.")

# %% [markdown]
# ## 1. Télécharger et contrôler les données
# Les fichiers viennent directement de Zenodo et de Figshare. Leur empreinte MD5 est comparée à celle publiée.

# %%
FICHIERS = {
    "LogChunks.zip": ("https://zenodo.org/api/records/3632351/files/LogChunks.zip/content", "aafa45079bdae44e340f4474ca5c4340"),
    "unzipped_logs.zip": ("https://ndownloader.figshare.com/files/61301440", "5e385a0685cad187ebeaeb9ef31c23b9"),
    "labels.csv": ("https://ndownloader.figshare.com/files/61301428", "79d75590f816d93faa89fecc3f4ab874"),
}


def empreinte(chemin):
    calcul = hashlib.md5()
    with open(chemin, "rb") as flux:
        for bloc in iter(lambda: flux.read(1 << 20), b""):
            calcul.update(bloc)
    return calcul.hexdigest()


def obtenir(nom):
    url, attendu = FICHIERS[nom]
    # Un jeu ajouté dans Kaggle (« Add Input ») ou déjà présent évite le téléchargement.
    for chemin in [TRAVAIL / nom, *Path("/kaggle/input").glob(f"**/{nom}")]:
        if chemin.exists() and empreinte(chemin) == attendu:
            return chemin
    chemin = TRAVAIL / nom
    debut = time.time()
    urllib.request.urlretrieve(url, chemin)
    if empreinte(chemin) != attendu:
        raise ValueError(f"{nom} : empreinte différente de celle publiée, relancer le téléchargement.")
    print(f"{nom} téléchargé et vérifié en {time.time() - debut:.0f} s")
    return chemin


LOGCHUNKS, JOURNAUX, ETIQUETTES = (obtenir(nom) for nom in FICHIERS)

# %% [markdown]
# ## 2. Nettoyer les journaux
# Les couleurs et les horodatages sont retirés. Les secrets, adresses et longs identifiants sont masqués.
# Cette cellule est la copie exacte de `devsec/ci_text.py` : l'application prépare donc les journaux comme
# pendant l'entraînement.

# %%
#@@ci_text@@

# %% [markdown]
# ## 3. Outils d'entraînement communs aux deux parties
# On réentraîne **toutes** les couches du modèle, avec une montée puis une baisse progressive du taux
# d'apprentissage.

# %%
tokeniseur = AutoTokenizer.from_pretrained(MODELE)


def fixer_graine(graine):
    random.seed(graine)
    np.random.seed(graine)
    torch.manual_seed(graine)
    torch.cuda.manual_seed_all(graine)


def precision_mixte():
    return torch.autocast(APPAREIL, dtype=torch.float16 if APPAREIL == "cuda" else torch.bfloat16)


def liberer():
    if APPAREIL == "cuda":
        torch.cuda.empty_cache()


def entrainer(modele, exemples_de, perte_de, epoques, titre=""):
    """exemples_de(époque) donne les exemples ; perte_de(modele, morceau) donne la perte d'un morceau de lot."""
    premiers = exemples_de(0)
    total = epoques * math.ceil(len(premiers) / LOT)
    chauffe = max(1, total // 10)
    fins = ("bias", "LayerNorm.weight", "norm.weight")
    optimiseur = torch.optim.AdamW([
        {"params": [p for n, p in modele.named_parameters() if not n.endswith(fins)], "weight_decay": 0.01},
        {"params": [p for n, p in modele.named_parameters() if n.endswith(fins)], "weight_decay": 0.0}], lr=TAUX)
    rythme = torch.optim.lr_scheduler.LambdaLR(
        optimiseur, lambda pas: min((pas + 1) / chauffe, max(0.0, (total - pas) / max(1, total - chauffe))))
    echelle = torch.amp.GradScaler("cuda", enabled=APPAREIL == "cuda")
    modele.train()
    for epoque in range(epoques):
        exemples = premiers if epoque == 0 else exemples_de(epoque)
        random.shuffle(exemples)
        cumul = 0.0
        for debut in range(0, len(exemples), LOT):
            lot = exemples[debut:debut + LOT]
            taille = math.ceil(len(lot) / FRACTIONS)
            for k in range(0, len(lot), taille):
                morceau = lot[k:k + taille]
                perte = perte_de(modele, morceau) * len(morceau) / len(lot)
                echelle.scale(perte).backward()
                cumul += perte.item() * len(lot)
            echelle.unscale_(optimiseur)
            torch.nn.utils.clip_grad_norm_(modele.parameters(), 1.0)
            echelle.step(optimiseur)
            echelle.update()
            optimiseur.zero_grad(set_to_none=True)
            rythme.step()
        if titre:
            print(f"  {titre} · époque {epoque + 1}/{epoques} · perte {cumul / len(exemples):.3f}", flush=True)
    return modele


# %% [markdown]
# # Partie A · Où est l'erreur ?
# Dans LogChunks, des chercheurs ont copié à la main le passage de chaque journal qui explique l'échec.
# On retrouve d'abord ce passage dans le journal, malgré les codes de couleur.

# %%
COULEUR = re.compile(r"(?:\x1b|\ufffd)?\[[0-9;?]*[mKGHJ]|\x1b\[[0-?]*[ -/]*[@-~]|\r|\x1b")
TRAVIS = re.compile(r"travis_(?:fold|time):\S*")


def compacte(texte):
    return re.sub(r"\s+", "", COULEUR.sub("", texte))


def situer(lignes, passage):
    """Première et dernière ligne du passage annoté, ou None s'il est introuvable."""
    nettes = [compacte(ligne) for ligne in lignes]
    vise = compacte(passage)
    texte, position = "".join(nettes), [i for i, ligne in enumerate(nettes) for _ in ligne]
    debut = texte.rfind(vise)
    if vise and debut >= 0:
        return position[debut], position[debut + len(vise) - 1]
    # Sinon : la zone du journal qui contient le plus de lignes du passage, au moins 60 %.
    voulues = {m for m in map(compacte, passage.split("\n")) if len(m) >= 4 and m != "nl"}
    trouvees = []
    for i, ligne in enumerate(nettes):
        if ligne in voulues:
            trouvees.append((i, ligne))
        elif len(ligne) >= 12:
            trouvees.extend((i, m) for m in voulues if len(m) >= 12 and (m in ligne or ligne in m))
    etendue, meilleur = max(4, 2 * len(passage.split("\n")) + 4), (0, None, None)
    for k, (i, _) in enumerate(trouvees):
        vues, fin = set(), i
        for j, m in trouvees[k:]:
            if j - i > etendue:
                break
            vues.add(m)
            fin = j
        if len(vues) >= meilleur[0]:
            meilleur = (len(vues), i, fin)
    return meilleur[1:] if voulues and meilleur[0] >= max(1, 0.6 * len(voulues)) else None


def charger_logchunks():
    journaux, perdus = [], 0
    with zipfile.ZipFile(LOGCHUNKS) as archive:
        fiches = sorted(n for n in archive.namelist() if n.endswith(".xml") and not n.startswith("__MACOSX"))
        for fiche in fiches:
            for exemple in ElementTree.fromstring(archive.read(fiche)).iter("Example"):
                nom = exemple.findtext("Log")
                lignes = archive.read("LogChunks/logs/" + nom).decode("utf-8", "replace").split("\n")
                passage = situer(lignes, exemple.findtext("Chunk") or "")
                if passage is None:
                    perdus += 1
                    continue
                gardees = []
                for i in range(len(lignes) - 1, -1, -1):
                    texte = clean(TRAVIS.sub("", lignes[i]))
                    if texte:
                        gardees.append((i, texte))
                    if len(gardees) == LIGNES_MAX:
                        break
                gardees.reverse()
                journaux.append(dict(nom=nom, depot=nom.split("/")[1], textes=[t for _, t in gardees],
                                     vrai=np.array([passage[0] <= i <= passage[1] for i, _ in gardees])))
    return journaux, perdus


debut = time.time()
journaux, perdus = charger_logchunks()
if ESSAI:
    journaux = journaux[::12]
visibles = sum(j["vrai"].any() for j in journaux)
print(f"{len(journaux)} journaux, {len({j['depot'] for j in journaux})} dépôts, {perdus} passages introuvables écartés "
      f"({time.time() - debut:.0f} s)")
print(f"Passage présent dans les {LIGNES_MAX} dernières lignes : {visibles} / {len(journaux)}. Les autres comptent comme ratés.")
print("Lignes par journal, médiane :", int(np.median([len(j['textes']) for j in journaux])),
      "· lignes du passage, médiane :", int(np.median([j["vrai"].sum() for j in journaux])))

# %% [markdown]
# ### Références
# 1. La **dernière ligne d'erreur**, sans les messages généraux comme « exited with 1 » : le réflexe habituel.
# 2. Un **TF-IDF par ligne** avec ses voisines, entraîné sur les mêmes plis.
#
# Une réponse est juste si la ligne proposée se trouve **dans** le passage marqué par les chercheurs.

# %%
ERREUR = re.compile(r"error|fail|exception|fatal|cannot|not found|traceback|panic", re.I)
GENERAL = re.compile(r"exited with|npm ERR!|lerna ERR!|Error \d+$|make(\[\d+\])?: \*\*\*|build failed|Command failed|Tests? failed"
                     r"|ELIFECYCLE|after_failure|failures?: 0|errors?: 0|0 fail", re.I)
plis_a = list(GroupKFold(PLIS).split(journaux, groups=[j["depot"] for j in journaux]))


def reflexe(j):
    """Score par ligne : la dernière ligne d'erreur d'abord, puis les précédentes."""
    return np.array([i if ERREUR.search(t) and not GENERAL.search(t) else -1e9 for i, t in enumerate(j["textes"])], dtype=float)


def voisines(j, i):
    t = j["textes"]
    return " \u2023 ".join((t[i - 1] if i else "", t[i], t[i + 1] if i + 1 < len(t) else ""))


hachage = HashingVectorizer(analyzer="char_wb", ngram_range=(2, 5), n_features=2 ** 20, alternate_sign=False)


def reference_lignes(appris):
    alea = random.Random(GRAINE)
    textes, cibles = [], []
    for k in appris:
        j = journaux[k]
        oui, non = np.flatnonzero(j["vrai"]), np.flatnonzero(~j["vrai"])
        choix = list(oui[:40]) + alea.sample(list(non), min(len(non), 80))
        textes += [voisines(j, i) for i in choix]
        cibles += [bool(j["vrai"][i]) for i in choix]
    modele = SGDClassifier(loss="log_loss", alpha=1e-6, class_weight="balanced", random_state=GRAINE)
    return modele.fit(hachage.transform(textes), cibles)


def juger(score, j):
    """Ligne la mieux notée dans le passage, puis l'une des trois meilleures (espacées d'au moins 3 lignes)."""
    if not len(score) or score.max() <= -1e8:
        return False, False
    ordre, choix = np.argsort(-score, kind="stable"), []
    for i in ordre[:400]:
        if all(abs(i - k) >= 3 for k in choix):
            choix.append(i)
        if len(choix) == 3:
            break
    return bool(j["vrai"][choix[0]]), bool(any(j["vrai"][i] for i in choix))


juste = {"reflexe": np.zeros((len(journaux), 2)), "tfidf": np.zeros((len(journaux), 2)), "affine": np.zeros((len(journaux), 2))}
debut = time.time()
for appris, teste in plis_a:
    lignes_ref = reference_lignes(appris)
    for k in teste:
        j = journaux[k]
        juste["reflexe"][k] = juger(reflexe(j), j)
        juste["tfidf"][k] = juger(lignes_ref.decision_function(hachage.transform([voisines(j, i) for i in range(len(j["textes"]))])), j)
for cle, nom in (("reflexe", "Dernière ligne d'erreur"), ("tfidf", "TF-IDF par ligne")):
    print(f"{nom:26} bonne ligne {juste[cle][:, 0].mean():.1%} · dans les 3 premières {juste[cle][:, 1].mean():.1%}")
print(f"({time.time() - debut:.0f} s)")

# %% [markdown]
# ### Fine-tuning
# Le modèle lit une fenêtre de lignes à la fois. Un jeton placé devant chaque ligne sert à répondre à la
# question « cette ligne fait-elle partie du passage qui explique l'échec ? ».

# %%
MARQUE = tokeniseur.sep_token_id
JETONS_LIGNE = 48 if not ESSAI else 16


def jetons(textes):
    if not textes:
        return []
    return [ids[:JETONS_LIGNE] for ids in tokeniseur(textes, add_special_tokens=False)["input_ids"]]


for j in journaux:
    j["jetons"] = jetons(j["textes"])


def fenetre(j, depart):
    return window(j["jetons"], depart, LONGUEUR, tokeniseur.cls_token_id, MARQUE)[:2]


def exemples_endroit(indices, epoque):
    """Par journal : une fenêtre autour du passage, une piégeuse (lignes d'erreur hors passage), deux au hasard."""
    alea, sortie = random.Random(GRAINE * 1000 + epoque), []
    for k in indices:
        j = journaux[k]
        n, oui = len(j["textes"]), np.flatnonzero(j["vrai"])
        departs = [alea.randrange(n) for _ in range(2)]
        if len(oui):
            departs.append(max(0, int(alea.choice(oui)) - alea.randrange(25)))
        pieges = [i for i in range(n) if not j["vrai"][i] and ERREUR.search(j["textes"][i])] if epoque == 0 else j["pieges"]
        j["pieges"] = pieges
        if pieges:
            departs.append(max(0, alea.choice(pieges) - alea.randrange(25)))
        for depart in departs:
            ids, lignes = fenetre(j, depart)
            if lignes:
                sortie.append((ids, [p for p, _ in lignes], [float(j["vrai"][i]) for _, i in lignes]))
    return sortie


def assembler(listes):
    largeur = max(map(len, listes))
    ids = torch.full((len(listes), largeur), tokeniseur.pad_token_id)
    masque = torch.zeros((len(listes), largeur), dtype=torch.long)
    for r, liste in enumerate(listes):
        ids[r, :len(liste)] = torch.tensor(liste)
        masque[r, :len(liste)] = 1
    return ids.to(APPAREIL), masque.to(APPAREIL)


def perte_endroit(modele, morceau):
    ids, masque = assembler([e[0] for e in morceau])
    with precision_mixte():
        sortie = modele(input_ids=ids, attention_mask=masque).logits[..., 0]
    rangs = torch.tensor([r for r, e in enumerate(morceau) for _ in e[1]], device=APPAREIL)
    places = torch.tensor([p for e in morceau for p in e[1]], device=APPAREIL)
    cibles = torch.tensor([c for e in morceau for c in e[2]], device=APPAREIL)
    return torch.nn.functional.binary_cross_entropy_with_logits(sortie[rangs, places].float(), cibles,
                                                                pos_weight=torch.tensor(3.0, device=APPAREIL))


def affiner_endroit(indices, titre=""):
    fixer_graine(GRAINE)
    modele = AutoModelForTokenClassification.from_pretrained(MODELE, num_labels=1).to(APPAREIL)
    return entrainer(modele, lambda epoque: exemples_endroit(indices, epoque), perte_endroit, EPOQUES_ENDROIT, titre)


@torch.inference_mode()
def noter_lignes(modele, indices):
    """Lit chaque journal en entier, par fenêtres qui se chevauchent, et garde le meilleur score de chaque ligne."""
    modele.eval()
    notes = {k: np.full(len(journaux[k]["textes"]), -1e9) for k in indices}
    travaux = [(k, *bloc) for k in indices for bloc in windows(journaux[k]["jetons"], LONGUEUR, tokeniseur.cls_token_id, MARQUE)]
    travaux.sort(key=lambda t: len(t[1]))
    for debut in range(0, len(travaux), 48):
        paquet = travaux[debut:debut + 48]
        ids, masque = assembler([t[1] for t in paquet])
        with precision_mixte():
            sortie = modele(input_ids=ids, attention_mask=masque).logits[..., 0]
        sortie = sortie.float().cpu().numpy()
        for r, (k, _, lignes) in enumerate(paquet):
            for place, i in lignes:
                notes[k][i] = max(notes[k][i], sortie[r, place])
    return notes


# %%
debut = time.time()
certitude = np.zeros(len(journaux))
for numero, (appris, teste) in enumerate(plis_a, 1):
    modele = affiner_endroit(appris)
    for k, note in noter_lignes(modele, teste).items():
        juste["affine"][k] = juger(note, journaux[k])
        certitude[k] = 1 / (1 + math.exp(-note.max())) if len(note) else 0
    print(f"Pli {numero}/{PLIS} · {len(teste)} journaux de dépôts jamais vus · bonne ligne {juste['affine'][teste, 0].mean():.1%} "
          f"(dernière erreur {juste['reflexe'][teste, 0].mean():.1%}, TF-IDF {juste['tfidf'][teste, 0].mean():.1%}) "
          f"· {time.time() - debut:.0f} s", flush=True)
    del modele
    liberer()

# %% [markdown]
# ### Résultats de la partie A
# L'intervalle est obtenu en tirant au sort les dépôts (bootstrap), car les journaux d'un même dépôt se
# ressemblent.

# %%
def intervalle(ecart_de, groupes, tirages=200 if ESSAI else 2000):
    alea, noms = np.random.default_rng(GRAINE), sorted(set(groupes))
    places = {g: np.flatnonzero(np.array(groupes) == g) for g in noms}
    valeurs = [ecart_de(np.concatenate([places[noms[k]] for k in alea.integers(0, len(noms), len(noms))])) for _ in range(tirages)]
    return [float(v) for v in np.percentile(valeurs, [2.5, 97.5])]


resultat_a = {cle: dict(bonne_ligne=float(juste[cle][:, 0].mean()), parmi_trois=float(juste[cle][:, 1].mean())) for cle in juste}
for cle, nom in (("reflexe", "Dernière ligne d'erreur"), ("tfidf", "TF-IDF par ligne"), ("affine", "Modèle affiné")):
    print(f"{nom:26} bonne ligne {resultat_a[cle]['bonne_ligne']:.1%} · dans les 3 premières {resultat_a[cle]['parmi_trois']:.1%}")
depots_a = [j["depot"] for j in journaux]
for autre, nom in (("reflexe", "la dernière ligne d'erreur"), ("tfidf", "le TF-IDF")):
    bornes = intervalle(lambda c, a=autre: juste["affine"][c, 0].mean() - juste[a][c, 0].mean(), depots_a)
    resultat_a[f"ecart_{autre}_ic95"] = bornes
    print(f"Écart avec {nom}, intervalle à 95 % : [{bornes[0]:+.1%} ; {bornes[1]:+.1%}]")
resultat_a["seuils"] = {}
for seuil in (0.5, 0.7, 0.8, 0.9, 0.95):
    garde = certitude >= seuil
    if garde.any():
        resultat_a["seuils"][str(seuil)] = dict(part=float(garde.mean()), bonne_ligne=float(juste["affine"][garde, 0].mean()))
        print(f"Confiance ≥ {seuil} : {garde.mean():.0%} des journaux, bonne ligne {juste['affine'][garde, 0].mean():.0%}")

# %% [markdown]
# # Partie B · De quel type est l'erreur ?
# Les 350 exécutions Figshare sont étiquetées par famille. On garde le nom du job, la commande en échec et
# les lignes de diagnostic les plus proches de la première erreur.

# %%
FAMILLES = ["Testing", "Code Check", "Compilation & Packaging", "Setup & Initialization"]
NOMS = {"Testing": "Tests", "Code Check": "Contrôle du code", "Compilation & Packaging": "Compilation et empaquetage",
        "Setup & Initialization": "Préparation de l'environnement"}


def charger_executions():
    with open(ETIQUETTES, encoding="utf-8-sig", newline="") as flux:
        lignes = [ligne for ligne in csv.DictReader(flux) if ligne["final_high_level_code"]]
    executions = []
    with zipfile.ZipFile(JOURNAUX) as archive:
        dossiers = defaultdict(list)
        for membre in archive.infolist():
            morceaux = membre.filename.split("/")
            if len(morceaux) == 3 and morceaux[2].endswith(".log") and membre.file_size:
                dossiers[morceaux[1].rsplit("_", 1)[1]].append(membre)
        for ligne in lignes:
            adresse = ligne["run_link"].split("/")
            textes = []
            for membre in sorted(dossiers[adresse[-1]], key=lambda m: m.filename):
                brut = archive.read(membre)
                if b"##[error]" not in brut:
                    continue
                job = re.sub(r"^\d+_|(_FAILED)?\.log$", "", membre.filename.split("/")[2])
                texte = job_excerpt(brut.decode("utf-8", "replace"), job)
                if texte:
                    textes.append(texte)
            executions.append(dict(id=adresse[-1], depot="/".join(adresse[3:5]),
                                   famille=ligne["final_high_level_code"], textes=textes[:JOBS_MAX]))
    return executions


executions = charger_executions()[::3 if ESSAI else 1]
hors_famille = [e for e in executions if e["famille"] not in FAMILLES]
sans_signal = [e for e in executions if e["famille"] in FAMILLES and not e["textes"]]
candidates = [e for e in executions if e["famille"] in FAMILLES and e["textes"]]
familles_du_texte, retenues, vus = defaultdict(set), [], set()
for e in candidates:
    familles_du_texte["\n".join(e["textes"])].add(e["famille"])
for e in candidates:
    cle = "\n".join(e["textes"])
    if len(familles_du_texte[cle]) == 1 and cle not in vus:
        vus.add(cle)
        retenues.append(e)
print(f"{len(executions)} exécutions étiquetées. Écartées : {len(hors_famille)} hors des quatre familles (déploiement, trop rare), "
      f"{len(sans_signal)} sans erreur dans le journal, {len(candidates) - len(retenues)} textes identiques ou contradictoires.")
y = np.array([FAMILLES.index(e["famille"]) for e in retenues])
depots = np.array([e["depot"] for e in retenues])
print(len(retenues), "exécutions retenues,", len(set(depots)), "dépôts :",
      {NOMS[f]: int((y == i).sum()) for i, f in enumerate(FAMILLES)})
print("\nExemple :\n" + retenues[0]["textes"][0][:600])

# %% [markdown]
# ### Référence : le classificateur TF-IDF du projet
# Même famille de modèle que le premier classificateur du projet : mots et fragments de mots, puis SVM linéaire.

# %%
plis_b = list(GroupKFold(PLIS).split(retenues, y, depots))
assert all(not set(depots[a]) & set(depots[t]) for a, t in plis_b)


def reference_famille():
    return make_pipeline(FeatureUnion([
        ("mots", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2, max_features=12000)),
        ("fragments", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=2, max_features=18000)),
    ]), LinearSVC(C=1, class_weight="balanced", random_state=42))


documents = np.array(["\n\n".join(e["textes"]) for e in retenues], dtype=object)
pred_reference = np.zeros(len(y), dtype=int)
for appris, teste in plis_b:
    pred_reference[teste] = reference_famille().fit(documents[appris], y[appris]).predict(documents[teste])


def scores(vrai, predit):
    return dict(exactitude=float(accuracy_score(vrai, predit)),
                f1_macro=float(f1_score(vrai, predit, average="macro", labels=range(4), zero_division=0)),
                rappel={NOMS[f]: float(r) for f, r in zip(FAMILLES, recall_score(vrai, predit, average=None, labels=range(4), zero_division=0))})


print("Référence TF-IDF :", json.dumps(scores(y, pred_reference), ensure_ascii=False))

# %% [markdown]
# ### Fine-tuning
# Chaque exécution pèse autant, quel que soit son nombre de jobs, et les familles rares pèsent plus dans
# l'erreur. La réponse d'une exécution est la moyenne des réponses de ses jobs.

# %%
def preparer(textes):
    return tokeniseur(textes, padding=True, truncation=True, max_length=LONGUEUR, return_tensors="pt").to(APPAREIL)


def affiner_famille(indices, titre=""):
    fixer_graine(GRAINE)
    modele = AutoModelForSequenceClassification.from_pretrained(
        MODELE, num_labels=4, id2label={i: NOMS[f] for i, f in enumerate(FAMILLES)},
        label2id={NOMS[f]: i for i, f in enumerate(FAMILLES)}).to(APPAREIL)
    exemples = [(texte, y[i], 1 / len(retenues[i]["textes"])) for i in indices for texte in retenues[i]["textes"]]
    effectifs = np.bincount(y[indices], minlength=4)
    poids_famille = torch.tensor(np.sqrt(effectifs.max() / effectifs), dtype=torch.float32, device=APPAREIL)

    def perte(modele, morceau):
        entree = preparer([e[0] for e in morceau])
        cible = torch.tensor([e[1] for e in morceau], device=APPAREIL)
        poids = torch.tensor([e[2] for e in morceau], dtype=torch.float32, device=APPAREIL) * poids_famille[cible]
        with precision_mixte():
            sortie = modele(**entree).logits
        return (torch.nn.functional.cross_entropy(sortie.float(), cible, reduction="none") * poids).sum() / poids.sum()

    return entrainer(modele, lambda epoque: list(exemples), perte, EPOQUES_FAMILLE, titre)


@torch.inference_mode()
def probabilites(modele, indices):
    modele.eval()
    textes = [(i, texte) for i in indices for texte in retenues[i]["textes"]]
    somme, nombre = defaultdict(lambda: np.zeros(4)), Counter()
    for debut in range(0, len(textes), 32):
        with precision_mixte():
            sortie = modele(**preparer([t for _, t in textes[debut:debut + 32]])).logits
        for (i, _), p in zip(textes[debut:debut + 32], torch.softmax(sortie.float(), -1).cpu().numpy()):
            somme[i] += p
            nombre[i] += 1
    return np.array([somme[i] / nombre[i] for i in indices])


proba = np.zeros((len(y), 4))
debut = time.time()
for numero, (appris, teste) in enumerate(plis_b, 1):
    modele = affiner_famille(appris)
    proba[teste] = probabilites(modele, teste)
    s, r = scores(y[teste], proba[teste].argmax(1)), scores(y[teste], pred_reference[teste])
    print(f"Pli {numero}/{PLIS} · {len(teste)} exécutions de dépôts jamais vus · exactitude {s['exactitude']:.1%} "
          f"(TF-IDF {r['exactitude']:.1%}) · F1 macro {s['f1_macro']:.3f} (TF-IDF {r['f1_macro']:.3f}) "
          f"· {time.time() - debut:.0f} s", flush=True)
    del modele
    liberer()
pred_affine = proba.argmax(1)

# %% [markdown]
# ### Résultats de la partie B

# %%
resultat_b = {"affine": scores(y, pred_affine), "tfidf": scores(y, pred_reference), "toujours_tests": scores(y, np.zeros(len(y), dtype=int))}
print(f"{'':28}{'Exactitude':>12}{'F1 macro':>10}")
for nom, cle in (("Toujours répondre « Tests »", "toujours_tests"), ("TF-IDF du projet", "tfidf"), ("Modèle affiné", "affine")):
    print(f"{nom:28}{resultat_b[cle]['exactitude']:>12.1%}{resultat_b[cle]['f1_macro']:>10.3f}")
print("\nRappel par famille :")
for f in FAMILLES:
    print(f"  {NOMS[f]:32} affiné {resultat_b['affine']['rappel'][NOMS[f]]:.0%} · TF-IDF {resultat_b['tfidf']['rappel'][NOMS[f]]:.0%}")
for mesure, nom in (("f1_macro", "F1 macro"), ("exactitude", "Exactitude")):
    bornes = intervalle(lambda c, m=mesure: scores(y[c], pred_affine[c])[m] - scores(y[c], pred_reference[c])[m], list(depots))
    resultat_b[f"ecart_{mesure}_ic95"] = bornes
    print(f"{nom}, écart affiné − TF-IDF, intervalle à 95 % : [{bornes[0]:+.3f} ; {bornes[1]:+.3f}]")
confiance, resultat_b["seuils"] = proba.max(1), {}
for seuil in (0.5, 0.6, 0.7, 0.8, 0.9):
    garde = confiance >= seuil
    if garde.any():
        resultat_b["seuils"][str(seuil)] = dict(part=float(garde.mean()), exactitude=float((pred_affine[garde] == y[garde]).mean()))
        print(f"Confiance ≥ {seuil} : {garde.mean():.0%} des exécutions, exactitude {resultat_b['seuils'][str(seuil)]['exactitude']:.0%}")

confusion = confusion_matrix(y, pred_affine, labels=range(4))
figure, axe = plt.subplots(figsize=(6.4, 5))
part = confusion / confusion.sum(1, keepdims=True)
axe.imshow(part, cmap="Blues", vmin=0, vmax=1)
axe.set_xticks(range(4), [NOMS[f] for f in FAMILLES], rotation=25, ha="right")
axe.set_yticks(range(4), [NOMS[f] for f in FAMILLES])
for i in range(4):
    for j in range(4):
        axe.text(j, i, confusion[i, j], ha="center", va="center", color="white" if part[i, j] > 0.5 else "black")
axe.set_xlabel("Famille proposée")
axe.set_ylabel("Vraie famille")
axe.set_title("Partie B · modèle affiné, dépôts jamais vus")
figure.tight_layout()
figure.savefig(TRAVAIL / "confusion.png", dpi=150)
plt.show()

# %% [markdown]
# # Modèles finaux
# Les modèles livrés sont réentraînés sur toutes les données, avec les mêmes réglages. Leur score attendu est
# celui mesuré plus haut sur des dépôts jamais vus. Ils sont exportés au format ONNX, que DevSec exécute sur un
# simple processeur. Les poids sont rangés en demi-précision : le fichier est deux fois plus petit et les
# réponses restent les mêmes. Une version en entiers 8 bits a été essayée, mais elle changeait la ligne choisie.

# %%
import onnx
from onnxruntime import InferenceSession

SORTIE = TRAVAIL / "ci-modele"
SORTIE.mkdir(exist_ok=True)


class Logits(torch.nn.Module):
    def __init__(self, modele):
        super().__init__()
        self.modele = modele

    def forward(self, input_ids, attention_mask):
        return self.modele(input_ids=input_ids, attention_mask=attention_mask).logits


def exporter(modele, nom):
    modele = modele.eval().to("cpu").float()
    brut, exemple = TRAVAIL / f"{nom}_complet.onnx", tokeniseur(["job: test\nstep: pytest"], return_tensors="pt")
    axes = {"input_ids": {0: "lot", 1: "jetons"}, "attention_mask": {0: "lot", 1: "jetons"}, "logits": {0: "lot"}}
    if nom == "endroit":
        axes["logits"][1] = "jetons"
    torch.onnx.export(Logits(modele).eval(), (exemple["input_ids"], exemple["attention_mask"]), str(brut), dynamo=False, opset_version=17,
                      input_names=["input_ids", "attention_mask"], output_names=["logits"], dynamic_axes=axes)
    graphe = onnx.load(str(brut))
    for poids in graphe.graph.initializer:
        if poids.data_type == onnx.TensorProto.FLOAT and len(poids.dims) > 1:
            entier = poids.name
            demi = onnx.numpy_helper.to_array(poids).astype(np.float16)
            poids.CopyFrom(onnx.numpy_helper.from_array(demi, entier + "_demi"))
            graphe.graph.node.insert(0, onnx.helper.make_node("Cast", [entier + "_demi"], [entier], to=onnx.TensorProto.FLOAT))
    onnx.save(graphe, str(SORTIE / f"{nom}.onnx"))
    brut.unlink()
    return modele, InferenceSession(str(SORTIE / f"{nom}.onnx"), providers=["CPUExecutionProvider"])


def executer(session, ids):
    entree = np.array([ids], dtype=np.int64)
    return session.run(None, {"input_ids": entree, "attention_mask": np.ones_like(entree)})[0][0]


endroit, session_a = exporter(affiner_endroit(range(len(journaux)), "Endroit"), "endroit")
liberer()
famille, session_b = exporter(affiner_famille(np.arange(len(y)), "Famille"), "famille")
liberer()
tokeniseur.backend_tokenizer.save(str(SORTIE / "tokenizer.json"))

# Contrôle : les fichiers exportés donnent les mêmes réponses que PyTorch.
accord_a = accord_b = 0
alea = random.Random(GRAINE)
with torch.inference_mode():
    for k in alea.sample(range(len(journaux)), 20):
        ids, lignes = fenetre(journaux[k], max(0, len(journaux[k]["textes"]) - 30))
        places = [p for p, _ in lignes]
        attendu = endroit(input_ids=torch.tensor([ids]), attention_mask=torch.ones(1, len(ids), dtype=torch.long)).logits[0, places, 0]
        accord_a += int(attendu.argmax()) == int(executer(session_a, ids)[places, 0].argmax())
    for i in alea.sample(range(len(retenues)), 20):
        ids = tokeniseur(retenues[i]["textes"][0], truncation=True, max_length=LONGUEUR)["input_ids"]
        attendu = famille(input_ids=torch.tensor([ids]), attention_mask=torch.ones(1, len(ids), dtype=torch.long)).logits[0]
        accord_b += int(attendu.argmax()) == int(executer(session_b, ids).argmax())
print(f"Accord entre les fichiers exportés et PyTorch : endroit {accord_a}/20, famille {accord_b}/20")
if min(accord_a, accord_b) < 19:
    raise ValueError("Les fichiers exportés ne donnent pas les mêmes réponses que PyTorch : ne pas les utiliser.")

# %%
fiche = dict(
    version="devsec-ci-1", essai=ESSAI, modele_de_base=MODELE, longueur=LONGUEUR, jetons_ligne=JETONS_LIGNE, lignes_max=LIGNES_MAX,
    jeton_debut=tokeniseur.cls_token_id, jeton_ligne=MARQUE, familles=[NOMS[f] for f in FAMILLES], date=time.strftime("%Y-%m-%d"),
    donnees=dict(endroit=dict(source="10.5281/zenodo.3632351", licence="CC BY 4.0", journaux=len(journaux), depots=len(set(depots_a)),
                              passages_introuvables=perdus),
                 famille=dict(source="10.6084/m9.figshare.31141711.v3", executions=len(retenues), depots=len(set(depots)),
                              par_famille={NOMS[f]: int((y == i).sum()) for i, f in enumerate(FAMILLES)}),
                 md5={n: v[1] for n, v in FICHIERS.items()}),
    reglages=dict(plis=PLIS, epoques_endroit=EPOQUES_ENDROIT, epoques_famille=EPOQUES_FAMILLE, lot=LOT, taux=TAUX, graine=GRAINE,
                  jobs_max=JOBS_MAX),
    resultats=dict(endroit=resultat_a, famille=resultat_b, confusion_famille=confusion.tolist()),
    accord_onnx=dict(endroit=f"{accord_a}/20", famille=f"{accord_b}/20"),
    sha256={n: hashlib.sha256((SORTIE / n).read_bytes()).hexdigest() for n in ("endroit.onnx", "famille.onnx", "tokenizer.json")},
    environnement=dict(python=platform.python_version(), torch=torch.__version__, transformers=transformers.__version__,
                       sklearn=sklearn.__version__, appareil=torch.cuda.get_device_name(0) if APPAREIL == "cuda" else "processeur"))
(SORTIE / "fiche.json").write_text(json.dumps(fiche, ensure_ascii=False, indent=2), encoding="utf-8")
with open(SORTIE / "predictions.csv", "w", newline="", encoding="utf-8-sig") as flux:
    ecriture = csv.writer(flux)
    ecriture.writerow(["partie", "journal", "depot", "vrai", "affine", "confiance", "reference"])
    for j, a, c, r in zip(journaux, juste["affine"], certitude, juste["tfidf"]):
        ecriture.writerow(["endroit", j["nom"], j["depot"], "passage annoté", "bonne ligne" if a[0] else "ratée", f"{c:.3f}",
                           "bonne ligne" if r[0] else "ratée"])
    for e, vrai, p, r in zip(retenues, y, proba, pred_reference):
        ecriture.writerow(["famille", e["id"], e["depot"], NOMS[FAMILLES[vrai]], NOMS[FAMILLES[p.argmax()]], f"{p.max():.3f}",
                           NOMS[FAMILLES[r]]])
with zipfile.ZipFile(TRAVAIL / "devsec_ci_modele.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    for fichier in [*sorted(SORTIE.iterdir()), TRAVAIL / "confusion.png"]:
        archive.write(fichier, f"ci-modele/{fichier.name}")
print(f"Terminé en {(time.time() - DEBUT) / 60:.0f} minutes. Fichier à télécharger : devsec_ci_modele.zip "
      f"({(TRAVAIL / 'devsec_ci_modele.zip').stat().st_size / 1e6:.0f} Mo)")
if ESSAI:
    print("ATTENTION : version d'essai, ne pas utiliser ce modèle ni ces scores.")
