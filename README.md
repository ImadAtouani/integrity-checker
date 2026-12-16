# 🛡️ Integrity Checker

![CI](https://github.com/ImadAtouani/integrity-checker/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Vérificateur d'intégrité de fichiers, dans l'esprit de **Tripwire**, écrit en Python sans aucune dépendance.

L'idée : on calcule une **empreinte de référence** d'un dossier quand on sait qu'il est sain (un site web, une configuration, des binaires). Plus tard, on recalcule tout et on compare : le moindre fichier ajouté, modifié ou supprimé se voit, même si sa taille et sa date n'ont pas bougé.

![Fenêtre d'Integrity Checker : quatre changements détectés dans un site web (fichier modifié, ajouté, déplacé, permissions changées)](docs/app.png)

## Télécharger l'application (Windows)

Téléchargez **IntegrityChecker.exe** depuis la [dernière version](https://github.com/ImadAtouani/integrity-checker/releases/latest), puis lancez-le : rien à installer, pas besoin de Python.

L'exécutable n'est pas signé : Windows SmartScreen peut afficher « Windows a protégé votre ordinateur ». Cliquez sur **Informations complémentaires**, puis **Exécuter quand même**. Il est construit par la CI de ce dépôt ; son empreinte SHA-256 est publiée avec chaque version :

```powershell
Get-FileHash IntegrityChecker.exe
```

Dans la fenêtre :

1. **Choisir...** le dossier à protéger (un site web, une configuration, des programmes) et, si besoin, des exclusions (`*.log, cache`).
2. **Créer la référence** quand vous savez que le dossier est sain. Elle est signée et rangée dans `~/.integrity/references`, hors du dossier surveillé. La remplacer plus tard demande une confirmation.
3. **Vérifier** : la liste des changements s'affiche, ou « Aucun changement ». Une référence retouchée, ancienne ou d'un autre dossier est refusée, en rouge.
4. **Surveiller** : une vérification toutes les 10 s à 5 min, les alertes s'ajoutent en haut du tableau. Si la fenêtre est en arrière-plan, son titre affiche le nombre d'alertes.

Depuis les sources : `python -m integrity.app` (Tkinter est fourni avec Python sous Windows et macOS ; sous Debian ou Ubuntu : `sudo apt install python3-tk`).

## Installation (ligne de commande)

```bash
git clone https://github.com/ImadAtouani/integrity-checker.git
cd integrity-checker
pip install -e .
```

Ou sans installation : `python -m integrity ...`

## Utilisation

```bash
# 1. Empreinte de référence signée, quand le dossier est sain
#    (au premier lancement, crée la clé secrète ~/.integrity/key)
integrity init /var/www/site -o baseline.json

# 2. Plus tard : qu'est-ce qui a changé ?
integrity check -b baseline.json
```

Exemple après quelques changements (configuration SSH modifiée, fichier ajouté, image déplacée, permissions changées) :

```
Dossier    : /var/www/site
Référence  : baseline.json (créée le 2026-12-14T12:20:55+00:00, signature valide)
4 fichier(s) vérifié(s) en 0.00 s

~ modifié               sshd_config  (19 → 20 octets)
+ ajouté                backdoor.php  (1 octet)
> déplacé               logo.png  (→ img/logo.png)
* permissions changées  index.html  (644 → 444)

4 changement(s) : 1 modifié, 1 ajouté, 1 déplacé, 1 permissions changées
```

`check` renvoie le code **0** si rien n'a changé, **1** si des changements sont détectés et **2** en cas d'erreur : il s'utilise tel quel dans un script ou une tâche planifiée. Sans dossier en argument, il vérifie celui enregistré dans la référence.

| Symbole | Changement |
|---|---|
| `~` | contenu modifié (ou fichier remplacé par un lien) |
| `-` | fichier supprimé |
| `+` | fichier ajouté |
| `>` | fichier déplacé : son contenu exact réapparaît sous un autre nom |
| `*` | permissions changées (un `chmod 777` sur un script, par exemple) |
| `!` | fichier devenu illisible : ce n'est pas une suppression, on le signale à part |

Pour chaque fichier, la référence (JSON) contient :

| Champ | Contenu |
|---|---|
| `sha256` | empreinte SHA-256 du contenu |
| `size` | taille en octets |
| `mtime_ns` | date de dernière modification (nanosecondes) |
| `mode` | permissions en octal, par exemple `644` (sous Windows : `666`, ou `444` en lecture seule) |
| `kind` | `file`, ou `symlink` pour un lien symbolique (avec sa cible dans `target`) |

### Exclusions

Certains fichiers changent tout le temps (journaux, cache) et noieraient les vraies alertes. On les exclut à la création de la référence :

```bash
integrity init /var/www/site -o baseline.json -x "*.log" -x cache -x /tmp/*
```

| Motif | Exclut |
|---|---|
| `*.log` | tout fichier ou dossier dont le nom correspond, à n'importe quel niveau |
| `cache` ou `cache/` | tout dossier `cache`, avec son contenu (il n'est même pas parcouru) |
| `/config.php` | seulement `config.php` à la racine du dossier surveillé |
| `var/tmp/*` | les chemins complets qui correspondent, depuis la racine |

Les motifs sont **enregistrés dans la référence, donc signés** : `check` et `watch` réutilisent exactement les mêmes. Un attaquant ne peut pas ajouter une exclusion pour cacher un fichier, car cela invaliderait la signature. Les motifs sont sensibles à la casse sur tous les systèmes.

### Surveillance continue

```bash
integrity watch -b baseline.json -i 30 --log alertes.jsonl
```

```
Surveillance de /var/www/site toutes les 30 s (Ctrl+C pour arrêter)
Aucun écart avec la référence pour l'instant.
[14:02:31] + ajouté                upload/porte.php  (31 octets)
[14:05:01] ~ modifié               index.php  (412 → 530 octets)
[14:06:31] = rétabli               index.php  (de nouveau conforme (était : modifié))
```

- Une vérification complète toutes les `-i` secondes (60 par défaut, 1 au minimum).
- **Une alerte par changement nouveau**, pas une à chaque tour. Un changement qui évolue (fichier modifié une deuxième fois, même à taille égale) en redonne une ; un fichier remis dans son état d'origine donne une alerte « rétabli ».
- La référence est chargée et sa signature vérifiée **une seule fois** au démarrage : la retoucher pendant la surveillance est sans effet.
- `--log` ajoute chaque alerte au format **JSON Lines** (une alerte JSON par ligne, avec l'heure), facile à relire ou à envoyer à un SIEM. Le journal doit être rangé **hors du dossier surveillé** : dedans, il faudrait l'exclure, et on pourrait y effacer des alertes sans être vu. Il est ouvert sans suivre les liens symboliques (`O_NOFOLLOW`) : un journal remplacé par un lien ne fait pas écrire ailleurs.
- `--count N` s'arrête après N vérifications (pour un script ou une tâche planifiée). Le code de sortie est 1 s'il reste des écarts à la fin.

### Référence signée (HMAC)

Sans protection, quelqu'un qui modifie des fichiers peut aussi recalculer la référence : la vérification ne verrait plus rien. La référence est donc **signée avec HMAC-SHA256** et une clé secrète de 256 bits, créée au premier `init` dans `~/.integrity/key` (droits `600` sous Linux et macOS). `check` vérifie la signature avant de faire confiance à la référence :

```
$ integrity check -b baseline.json
Erreur : signature invalide : la référence a été modifiée après sa création
```

- La signature porte sur le JSON sous une forme canonique (clés triées, sans espaces) : changer la mise en page du fichier ne l'invalide pas, changer une seule empreinte si.
- Une référence refaite par un attaquant avec sa propre clé est refusée (« référence signée avec une autre clé ») : la référence contient un identifiant public de la clé, qui ne la révèle pas.
- La comparaison des signatures se fait en temps constant (`hmac.compare_digest`).
- **Une référence ne vaut que pour son dossier.** Une référence valide d'un autre dossier est refusée : sinon, on pourrait vérifier un dossier compromis avec la référence d'un dossier sain. Pour comparer volontairement une copie ou une sauvegarde à l'original, il faut le demander avec `--other-folder`.
- **Pas de retour en arrière.** Une ancienne référence reste correctement signée. Sans protection, on pourrait la remettre en place pour faire accepter un ancien état, par exemple un fichier vulnérable supprimé depuis. `init` note donc la signature de la dernière référence de chaque dossier dans `~/.integrity/key.history.json`, à côté de la clé, et toute autre référence de ce dossier est refusée. On compare la signature exacte plutôt qu'une date : deux références créées dans la même seconde ne peuvent pas être confondues. Un historique abîmé bloque la vérification au lieu de tout accepter.
- **La clé doit rester hors de portée de l'attaquant** : hors du dossier surveillé (un avertissement s'affiche sinon), idéalement lisible par l'administrateur seul, ou même sur une autre machine (`-k` pour choisir le fichier). Un attaquant qui lit la clé peut signer une fausse référence : c'est la limite de toute signature symétrique.

## Comment ça marche

- **SHA-256, lu par blocs d'1 Mo** : un fichier de plusieurs Go ne remplit pas la mémoire. Changer un seul octet change toute l'empreinte, et fabriquer un autre contenu avec la même empreinte est hors de portée.
- **Les liens symboliques ne sont jamais suivis.** Un lien est enregistré comme un lien, avec sa cible. Sinon, un lien ajouté dans le dossier pourrait faire lire n'importe quel fichier du système, ou faire tourner le parcours en rond. Les jonctions Windows sont traitées de la même façon, quelle que soit la version de Python (attribut `FILE_ATTRIBUTE_REPARSE_POINT`), et un dossier déjà parcouru ne l'est jamais deux fois.
- **Résistant aux échanges pendant le parcours.** Sous Linux et macOS, le parcours avance par descripteurs de dossier (`openat`) : un dossier remplacé par un lien après son ouverture ne peut pas faire sortir de l'arborescence. `O_NOFOLLOW` refuse d'ouvrir un lien glissé à la place d'un fichier, et `O_NONBLOCK` évite de rester bloqué sur un tube nommé. Taille, date et permissions viennent de `fstat` sur le fichier ouvert : elles décrivent bien le contenu haché.
- **Les fichiers spéciaux sont ignorés** (tubes nommés, sockets, périphériques) : lire un tube nommé bloquerait le programme.
- **Les fichiers illisibles sont signalés**, pas ignorés en silence. Un fichier ajouté puis rendu illisible (`chmod 000`) apparaît comme changement : sinon, ce serait une façon simple de cacher un ajout. Un fichier dont le dossier est devenu illisible n'est pas compté comme supprimé.
- **Écriture atomique** de la référence (fichier temporaire puis `os.replace`) : une coupure ne laisse jamais une référence à moitié écrite. Si la référence est rangée dans le dossier surveillé, elle est exclue du calcul.
- **Le contenu compte, pas la date.** Un attaquant peut remettre l'ancienne date sur un fichier modifié (*timestomping*) : l'empreinte le trahit quand même. À l'inverse, un fichier seulement « touché » (date changée, contenu identique) n'est pas signalé.
- **Déplacements** : un fichier supprimé dont le contenu exact réapparaît ailleurs est signalé comme déplacé. Les fichiers vides sont exclus de ce rapprochement, car ils ont tous la même empreinte.
- Les noms de fichiers sont affichés sans leurs caractères de contrôle : un fichier nommé avec des séquences d'échappement ne peut pas maquiller le terminal.

## Tests

```bash
python -m unittest discover -s tests -v
```

Les tests de la fenêtre pilotent la vraie application (création, vérification, référence retouchée, surveillance) ; ils sont ignorés sans écran, donc sous Linux dans la CI. Aucun test n'utilise la clé de votre dossier personnel.

## Construire l'exécutable

```bash
pip install . pyinstaller
pyinstaller --onefile --windowed --name IntegrityChecker --icon integrity/assets/icon.ico --add-data "integrity/assets;integrity/assets" packaging/integrity_app.py
```

## Feuille de route

- [x] Empreinte de référence d'un dossier (SHA-256, taille, date, permissions)
- [x] Comparaison : fichiers ajoutés, modifiés, supprimés, permissions changées
- [x] Référence signée (HMAC) : une référence falsifiée est détectée
- [x] Surveillance continue avec alertes et exclusions
- [x] Application Windows
- [x] Version 1.0.0 avec un `.exe` Windows

## Licence

MIT
