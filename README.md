# 🛡️ Integrity Checker

![CI](https://github.com/ImadAtouani/integrity-checker/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Vérificateur d'intégrité de fichiers, dans l'esprit de **Tripwire**, écrit en Python sans aucune dépendance.

L'idée : on calcule une **empreinte de référence** d'un dossier quand on sait qu'il est sain (un site web, une configuration, des binaires). Plus tard, on recalcule tout et on compare : le moindre fichier ajouté, modifié ou supprimé se voit, même si sa taille et sa date n'ont pas bougé.

## Installation

```bash
git clone https://github.com/ImadAtouani/integrity-checker.git
cd integrity-checker
pip install -e .
```

Ou sans installation : `python -m integrity ...`

## Utilisation

```bash
# Empreinte de référence du dossier
integrity init /var/www/site -o baseline.json
```

Pour chaque fichier, la référence (JSON) contient :

| Champ | Contenu |
|---|---|
| `sha256` | empreinte SHA-256 du contenu |
| `size` | taille en octets |
| `mtime_ns` | date de dernière modification (nanosecondes) |
| `mode` | permissions en octal, par exemple `644` (sous Windows : `666`, ou `444` en lecture seule) |
| `kind` | `file`, ou `symlink` pour un lien symbolique (avec sa cible dans `target`) |

## Comment ça marche

- **SHA-256, lu par blocs d'1 Mo** : un fichier de plusieurs Go ne remplit pas la mémoire. Changer un seul octet change toute l'empreinte, et fabriquer un autre contenu avec la même empreinte est hors de portée.
- **Les liens symboliques ne sont jamais suivis.** Un lien est enregistré comme un lien, avec sa cible. Sinon, un lien ajouté dans le dossier pourrait faire lire n'importe quel fichier du système, ou faire tourner le parcours en rond. Les jonctions Windows sont traitées de la même façon.
- **Taille, date et permissions viennent du fichier ouvert** (`fstat` sur le descripteur haché) : elles décrivent bien le contenu lu, même si le fichier est remplacé pendant le parcours. Sous Linux et macOS, `O_NOFOLLOW` refuse en plus d'ouvrir un lien glissé à la place du fichier.
- **Les fichiers spéciaux sont ignorés** (tubes nommés, sockets, périphériques) : lire un tube nommé bloquerait le programme.
- **Les fichiers illisibles sont signalés**, pas ignorés en silence.
- **Écriture atomique** de la référence (fichier temporaire puis `os.replace`) : une coupure ne laisse jamais une référence à moitié écrite. Si la référence est rangée dans le dossier surveillé, elle est exclue du calcul.
- Les noms de fichiers sont affichés sans leurs caractères de contrôle : un fichier nommé avec des séquences d'échappement ne peut pas maquiller le terminal.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Feuille de route

- [x] Empreinte de référence d'un dossier (SHA-256, taille, date, permissions)
- [ ] Comparaison : fichiers ajoutés, modifiés, supprimés, permissions changées
- [ ] Référence signée (HMAC) : une référence falsifiée est détectée
- [ ] Surveillance continue avec alertes et exclusions
- [ ] Application Windows
- [ ] Version 1.0.0 avec un `.exe` Windows

## Licence

MIT
