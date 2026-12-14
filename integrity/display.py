"""Affichage sûr d'un nom de fichier."""


def safe(text: str) -> str:
    """Neutralise les caractères de contrôle d'un nom de fichier : un fichier nommé avec des séquences
    d'échappement ou un U+202E pourrait sinon maquiller l'affichage du terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
