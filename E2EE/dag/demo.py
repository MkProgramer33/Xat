"""
demo.py — Narración de principio a fin del Public Bulletin Board (DAG de notas).

PARTE A — Inmutabilidad por encadenamiento de hashes:
  Se construye un DAG, se verifica su integridad, se ALTERA una nota antigua y se
  comprueba que verify_integrity() detecta tanto la nota corrupta como todos los
  enlaces rotos aguas abajo (su abanico de descendientes).

PARTE B — Convergencia de puntas (k=2 vs k=1):
  Se simula la publicación de muchas notas y se mide tip_count() tras cada inserción.
  Con k=2 el nº de puntas se ESTABILIZA en un rango bajo (el grafo converge); con k=1
  el grafo se "deshilacha" y el nº de puntas crece sin control.

Ejecutar:  python3 demo.py   (desde el directorio dag/)
"""

from __future__ import annotations

import random

from dag import NoteDAG


SHORT = 10  # nº de caracteres del hash abreviado que mostramos


def short(h: str) -> str:
    return h[:SHORT]


def hr(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


# --------------------------------------------------------------------------- #
# PARTE A — Inmutabilidad
# --------------------------------------------------------------------------- #

def parte_a() -> None:
    hr("PARTE A — Inmutabilidad por encadenamiento de hashes")

    # rng fijo para una narración reproducible.
    dag = NoteDAG(difficulty=2, strategy="uniform", rng=random.Random(7))

    contenidos = [
        "genesis: tablon publico abierto",
        "anuncio: reunion del jueves",
        "venta: bici de segunda mano",
        "aviso: corte de agua manana",
        "respuesta: confirmo asistencia",
        "nota: gracias por la info",
        "aviso: cambio de aula",
        "cierre: resumen de la semana",
    ]

    print("\n1) Alta de notas (hash abreviado y puntas elegidas como padres):\n")
    orden = []  # guardamos los hashes en orden de creacion
    for c in contenidos:
        note = dag.add_note(c, pubkey="ephemeral-pk-demo")
        h = note.compute_hash()
        orden.append(h)
        padres = ", ".join(short(p) for p in note.parents) or "(genesis: sin padres)"
        print(f"   + {short(h)}  parents=[{padres}]  \"{note.content}\"")

    print("\n2) Representacion ASCII del DAG (nota -> padres):\n")
    tips = set(dag.get_tips())
    for h in orden:
        note = dag.notes[h]
        flecha = " -> " + ", ".join(short(p) for p in note.parents) if note.parents else " (raiz)"
        marca = "  <== PUNTA (tip)" if h in tips else ""
        print(f"   {short(h)}{flecha}{marca}")
    print(f"\n   Puntas actuales: {dag.tip_count()} -> {[short(t) for t in dag.get_tips()]}")

    print("\n3) verify_integrity() ANTES del ataque:")
    problemas = dag.verify_integrity()
    print(f"   Problemas detectados: {len(problemas)}  =>  "
          f"{'GRAFO INTEGRO (lista vacia)' if not problemas else problemas}")

    # Elegimos una nota ANTIGUA y NO-punta para atacar (la segunda creada).
    objetivo = orden[1]
    print(f"\n4) tamper() sobre una nota ANTIGUA (no es punta): {short(objetivo)}")
    print(f"   contenido original: \"{dag.notes[objetivo].content}\"")
    descendientes = dag.descendants_of(objetivo)
    dag.tamper(objetivo, "anuncio FALSIFICADO: reunion cancelada")
    print(f"   contenido tras tamper: \"{dag.notes[objetivo].content}\"")
    print(f"   (se reescribio el content SIN re-minar ni reparar a los {len(descendientes)} descendientes)")

    print("\n5) verify_integrity() DESPUES del ataque:")
    problemas = dag.verify_integrity()
    corruptas = [d for (t, d) in problemas if t == "corrupt"]
    rotos = [d for (t, d) in problemas if t == "broken_link"]
    print(f"   Notas corruptas ({len(corruptas)}): {[short(c) for c in corruptas]}")
    print(f"   Enlaces rotos aguas abajo ({len(rotos)}):")
    for r in rotos:
        print(f"      - {r}")
    print("\n   POR QUE: el hash de la nota incluye su content. Al cambiar el content,")
    print("   su huella recalculada ya NO coincide con el hash bajo el que estaba guardada")
    print("   (queda 'corrupt'), y como sus hijos referencian aquel hash antiguo, todas")
    print("   esas referencias quedan rotas. El pasado quedo 'sellado' por el futuro que se")
    print("   apoya en el: no se puede reescribir sin re-minar toda la descendencia.")


# --------------------------------------------------------------------------- #
# PARTE B — Convergencia de puntas
# --------------------------------------------------------------------------- #

def sparkline(valores) -> str:
    """Sparkline ASCII simple de una serie de enteros."""
    barras = " .:-=+*#%@"
    lo, hi = min(valores), max(valores)
    span = (hi - lo) or 1
    out = []
    for v in valores:
        idx = int((v - lo) / span * (len(barras) - 1))
        out.append(barras[idx])
    return "".join(out)


def simular(k: int, n: int, lam: int = 6, seed: int = 42) -> list:
    """Publica n notas (en RONDAS concurrentes) y devuelve la serie de tip_count().

    Por que rondas: si las notas se anadiesen estrictamente de una en una, cada nota
    consumiria la unica punta y produciria otra, y el conteo nunca pasaria de 1; no se
    veria ninguna dinamica. En un tablon real, varias notas se emiten "a la vez" y
    eligen padres sobre la MISMA foto de puntas sin haberse visto entre si. Modelamos
    eso con rondas de `lam` notas que seleccionan padres de un snapshot comun.

    Resultado de la dinamica:
      * k=2 -> cada nota consume 2 puntas y produce 1 => las puntas se cosen y el
               numero se ESTABILIZA en un rango acotado (convergencia).
      * k=1 -> cada nota consume <=1 punta y produce 1 => las puntas no se reducen y
               el numero CRECE sin control (el grafo se deshilacha).
    """
    dag = NoteDAG(difficulty=2, strategy="uniform", rng=random.Random(seed))
    serie = []

    # Genesis (sin padres).
    dag.add_note(f"genesis (k={k})", k=k)
    serie.append(dag.tip_count())
    added = 1

    while added < n:
        snapshot = dag.get_tips()           # foto de puntas comun a toda la ronda
        ronda = min(lam, n - added)
        for _ in range(ronda):
            parents = dag.select_parents(k=k, tips=snapshot)
            dag.add_note(f"nota #{added} (k={k})", k=k, parents=parents)
            added += 1
            serie.append(dag.tip_count())
    return serie


def parte_b() -> None:
    hr("PARTE B — Convergencia de puntas (k=2 estabiliza vs k=1 se deshilacha)")

    N = 50

    serie_k2 = simular(k=2, n=N)
    serie_k1 = simular(k=1, n=N)

    print(f"\n6) Publicacion de {N} notas con k=2 (cada nota cose 2 puntas en 1):\n")
    print(f"   tip_count tras cada alta:\n   {serie_k2}")
    print(f"\n   sparkline: |{sparkline(serie_k2)}|")
    print(f"   puntas al final: {serie_k2[-1]}   (max alcanzado: {max(serie_k2)})")

    print(f"\n7) Misma simulacion con k=1 (cada nota referencia 1 punta -> modo deshilachado):\n")
    print(f"   tip_count tras cada alta:\n   {serie_k1}")
    print(f"\n   sparkline: |{sparkline(serie_k1)}|")
    print(f"   puntas al final: {serie_k1[-1]}   (max alcanzado: {max(serie_k1)})")

    # Tabla comparativa por hitos.
    print("\n   Tabla comparativa (nº de puntas en distintos instantes):\n")
    print("      tras N notas |   k=2   |   k=1")
    print("      -------------+---------+--------")
    for marca in (5, 10, 20, 30, 40, N):
        i = marca - 1
        print(f"      {marca:>11}  |  {serie_k2[i]:>5}  |  {serie_k1[i]:>5}")

    print("\n8) CONCLUSION:")
    print(f"   Con k=2 el nº de puntas se estabiliza en torno a {serie_k2[-1]} (acotado), mientras")
    print(f"   que con k=1 crece sin control hasta {serie_k1[-1]}: k=2 cose las puntas y el grafo")
    print("   CONVERGE en anchura; k=1 las deja sueltas y el grafo se fragmenta. Recuerda:")
    print("   ambos publican las MISMAS 50 notas; k solo controla la ANCHURA (puntas), no")
    print("   cuantas notas se aceptan.")


if __name__ == "__main__":
    parte_a()
    parte_b()
    print()
