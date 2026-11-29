"""Anzahl mit richtiger Ein- oder Mehrzahl: „1 Tag“, „3 Tagen“, „1 Host“, „5 Hosts“ – statt „Tag(en)“.

    count(3, "Tag|Tagen")      -> "3 Tagen"
    count("1", "Host|Hosts")   -> "1 Host"
    {{ n|count("VM|VMs") }}    -> in Vorlagen

Die Formen stehen am Aufruf, weil der Fall vom Satz abhängt („in 3 Tagen“, „3 Tage alt“). Ins Englische kommen die
Texte über den Katalog: Muster „{0} Tagen“ → „{0} days“ (locale/en.json, Abschnitt patterns).
"""

from __future__ import annotations


def count(n, forms: str) -> str:
    one, _, many = str(forms).partition("|")
    many = many or one
    try:
        value = float(str(n).replace(",", "."))
    except (TypeError, ValueError):
        return f"{n} {many}"
    return f"{n} {one if value == 1 else many}"
