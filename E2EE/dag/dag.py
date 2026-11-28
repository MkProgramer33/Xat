"""
dag.py — La clase NoteDAG: el Public Bulletin Board como DAG de notas encadenadas.

Implementa los TRES mecanismos del PoC:

  1) Encadenamiento por hash (inmutabilidad): el hash de una nota incluye los hashes
     de sus padres; alterar una nota vieja cambia su hash y rompe las referencias que
     sus hijos tenían hacia ella. `verify_integrity()` detecta esto.

  2) Proof of Work (prueba de esfuerzo): una nota solo es válida si su hash empieza por
     `difficulty` ceros hexadecimales. `mine()` busca el nonce. Encarece falsificar:
     re-minar una nota alterada (y todo su abanico de descendientes) es costoso.

  3) Selección de DOS puntas (el corazón del PoC): cada nota referencia k=2 puntas
     (tips). Como cada nota CONSUME 2 puntas y PRODUCE 1, el número de puntas tiende a
     reducirse/estabilizarse: el grafo CONVERGE en anchura en vez de fragmentarse.
     Importante: k=2 NO limita cuántas notas se publican; solo controla la anchura
     (el número de puntas).

Todo en memoria; la red (peers y replicación) vive aparte, en `p2p.py`. Las
operaciones sobre el grafo están protegidas por `self.lock` porque el nodo las llama
desde varios hilos. Persistencia opcional a JSON.
"""

from __future__ import annotations

import json
import random
import threading
import time
from typing import Dict, Iterable, List, Optional, Tuple

from note import Note

# Límites de una nota recibida de fuera (ver `parse_note`).
MAX_CONTENT_BYTES = 64 * 1024
MAX_PARENTS = 8
_MAX_INT = 2 ** 63 - 1
_HEX = frozenset("0123456789abcdef")


def is_hash(value) -> bool:
    """True si `value` es un hash de nota: 64 caracteres hex en minúscula."""
    return isinstance(value, str) and len(value) == 64 and _HEX.issuperset(value)


def parse_note(d) -> Note:
    """Valida tipos y tamaños de un dict con la forma de `Note.to_dict()`.

    Conserva los campos tal cual (el hash depende de ellos). NO comprueba el PoW.
    Lanza ValueError si algo no cuadra.
    """
    if not isinstance(d, dict):
        raise ValueError("note must be an object")
    missing = {"content", "parents", "nonce", "timestamp", "pubkey"} - d.keys()
    if missing:
        raise ValueError(f"missing fields: {sorted(missing)}")

    content, parents, pubkey = d["content"], d["parents"], d["pubkey"]
    if not isinstance(content, str):
        raise ValueError("content must be a string")
    # encode() lanza UnicodeEncodeError (subclase de ValueError) con surrogates sueltos.
    if len(content.encode("utf-8")) > MAX_CONTENT_BYTES:
        raise ValueError("content too large")
    if not isinstance(parents, list) or len(parents) > MAX_PARENTS:
        raise ValueError(f"parents must be a list of at most {MAX_PARENTS}")
    if not all(is_hash(p) for p in parents):
        raise ValueError("every parent must be 64 lowercase hex chars")
    if pubkey is not None and not (isinstance(pubkey, str) and is_hash(pubkey.lower())):
        raise ValueError("pubkey must be null or 64 hex chars")
    for name in ("nonce", "timestamp"):
        # type() y no isinstance(): bool es subclase de int y cambiaría el hash.
        if type(d[name]) is not int or not 0 <= d[name] <= _MAX_INT:
            raise ValueError(f"{name} must be a non-negative integer")

    return Note(content=content, parents=list(parents), nonce=d["nonce"],
                timestamp=d["timestamp"], pubkey=pubkey)


class NoteDAG:
    def __init__(self, difficulty: int = 3, strategy: str = "uniform",
                 rng: Optional[random.Random] = None):
        """
        difficulty : nº de ceros hex iniciales exigidos al hash (PoW). 2-3 va rápido.
        strategy   : "uniform"  -> elige puntas al azar uniforme.
                     "weighted" -> prefiere puntas con más descendientes (más respaldo),
                                    lo que favorece aún más la convergencia.
        rng        : generador aleatorio inyectable (para demos reproducibles).
        """
        self.difficulty = difficulty
        self.strategy = strategy
        self.rng = rng or random.Random()

        # hash -> Note. La clave es la IDENTIDAD (hash) de la nota.
        self.notes: Dict[str, Note] = {}
        # hash -> nº de hijos (cuántas notas lo referencian como padre).
        # Una punta (tip) es una nota con child_count == 0.
        self.child_count: Dict[str, int] = {}
        # Reentrante: add_note -> select_parents / insert_note.
        self.lock = threading.RLock()

    # ------------------------------------------------------------------ #
    # Mecanismo 3: puntas (tips) y selección de padres
    # ------------------------------------------------------------------ #

    def get_tips(self) -> List[str]:
        """Puntas = notas que NINGUNA otra referencia como padre (child_count == 0)."""
        with self.lock:
            return [h for h, n in self.child_count.items() if n == 0]

    def tip_count(self) -> int:
        """Nº actual de puntas. Es la métrica de la dinámica de convergencia."""
        with self.lock:
            return sum(1 for c in self.child_count.values() if c == 0)

    def _descendant_count(self, h: str) -> int:
        """Nº de descendientes (peso acumulado) de la nota `h`.

        Usado por la estrategia 'weighted': una punta cuyo subárbol pasado es grande
        tiene más "respaldo". Para una punta (sin hijos) este valor es 0, así que
        ponderamos por (1 + nº de notas que la tienen como ancestro) para distinguirlas.
        """
        # BFS hacia atrás no aplica (queremos descendientes = quienes la referencian),
        # pero como las puntas no tienen hijos, medimos el "respaldo" del subgrafo que
        # cuelga de sus PADRES: aproximamos por el tamaño del cono pasado alcanzable.
        seen = set()
        stack = [h]
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in self.notes:
                continue
            seen.add(cur)
            stack.extend(self.notes[cur].parents)
        return len(seen)  # tamaño del cono pasado (incluida la propia nota)

    def select_parents(self, k: int = 2, tips: Optional[List[str]] = None) -> List[str]:
        """Elige k puntas DISTINTAS para la nota nueva.

        `tips` permite pasar un SNAPSHOT de puntas (en vez de las puntas vivas). Esto
        es clave para simular CONCURRENCIA: varias notas emitidas "a la vez" eligen
        padres sobre la misma foto de puntas sin verse entre sí. Si es None, se usan
        las puntas vivas del DAG.

        Casos límite manejados explícitamente:
          * Génesis: no hay puntas -> devuelve [] (parents vacío).
          * Una sola punta -> referencia esa única punta (k efectivo = 1).
          * Nunca repite la misma punta como ambos padres (muestreo sin reemplazo).
        """
        tips = self.get_tips() if tips is None else list(tips)

        if not tips:
            return []  # génesis
        if len(tips) <= k:
            return list(tips)  # todas las puntas disponibles (k efectivo <= k)

        if self.strategy == "weighted":
            # Peso proporcional al respaldo (tamaño del cono pasado) de cada punta.
            weights = [self._descendant_count(t) for t in tips]
            return self._weighted_sample_without_replacement(tips, weights, k)

        # Estrategia por defecto: aleatoria uniforme, sin reemplazo.
        return self.rng.sample(tips, k)

    def _weighted_sample_without_replacement(
        self, items: List[str], weights: List[float], k: int
    ) -> List[str]:
        """Muestreo ponderado sin reemplazo (evita elegir la misma punta dos veces)."""
        items = list(items)
        weights = list(weights)
        chosen: List[str] = []
        for _ in range(min(k, len(items))):
            total = sum(weights)
            if total <= 0:
                # Todos los pesos a cero -> caemos a uniforme entre los restantes.
                idx = self.rng.randrange(len(items))
            else:
                r = self.rng.uniform(0, total)
                acc = 0.0
                idx = len(items) - 1
                for i, w in enumerate(weights):
                    acc += w
                    if r <= acc:
                        idx = i
                        break
            chosen.append(items.pop(idx))
            weights.pop(idx)
        return chosen

    # ------------------------------------------------------------------ #
    # Mecanismo 2: Proof of Work
    # ------------------------------------------------------------------ #

    def _target_prefix(self) -> str:
        """El target como prefijo de ceros hex: dificultad 3 -> '000'."""
        return "0" * self.difficulty

    def _meets_target(self, h: str) -> bool:
        return h.startswith(self._target_prefix())

    def mine(self, note: Note) -> str:
        """Itera `nonce` hasta que el hash cumpla el target. Devuelve el hash válido.

        Esto es lo que encarece falsificar: cualquier alteración obliga a repetir esta
        búsqueda, y en un DAG, a re-minar todo el abanico de descendientes.
        """
        note.nonce = 0
        while True:
            h = note.compute_hash()
            if self._meets_target(h):
                return h
            note.nonce += 1

    # ------------------------------------------------------------------ #
    # Mecanismo 1: alta de notas e integridad
    # ------------------------------------------------------------------ #

    def add_note(self, content: str, pubkey: Optional[str] = None, k: int = 2,
                 parents: Optional[List[str]] = None) -> Note:
        """select_parents -> construir nota -> minar -> insertar. Devuelve la nota.

        Si `parents` se pasa explícitamente, se omite la selección (útil para emitir
        un lote de notas concurrentes que ya eligieron padres sobre un mismo snapshot).
        """
        if parents is None:
            with self.lock:
                parents = self.select_parents(k=k)
        note = Note(
            content=content,
            parents=parents,
            timestamp=int(time.time()),
            pubkey=pubkey,
        )
        h = self.mine(note)  # encuentra nonce válido (PoW), fuera del lock
        self.insert_note(h, note)
        return note

    def insert_note(self, h: str, note: Note) -> bool:
        """Inserta una nota ya minada. Idempotente: False si ya estaba.

        Admite padres desconocidos (la réplica no garantiza orden): su contador de
        hijos queda apuntado y, cuando el padre llegue, no nacerá como punta.
        """
        with self.lock:
            if h in self.notes:
                return False
            self.notes[h] = note
            self.child_count.setdefault(h, 0)  # 0 = punta; >0 si ya llegó algún hijo
            for p in set(note.parents):
                # Cada padre deja de ser punta (o reduce su disponibilidad como tal).
                self.child_count[p] = self.child_count.get(p, 0) + 1
            return True

    def accept_note(self, note: Note) -> str:
        """Nota ajena: comprueba el PoW con la dificultad local y la inserta sin re-minar.

        Devuelve su hash (también si ya la teníamos). ValueError si el PoW no vale.
        """
        h = note.compute_hash()
        if not self._meets_target(h):
            raise ValueError("proof of work does not meet the difficulty")
        self.insert_note(h, note)
        return h

    # --- Lecturas seguras entre hilos ---

    def inventory(self) -> List[str]:
        with self.lock:
            return list(self.notes)

    def missing(self, hashes: Iterable[str]) -> List[str]:
        with self.lock:
            return [h for h in dict.fromkeys(hashes) if h not in self.notes]

    def notes_by_hash(self, hashes: Iterable[str]) -> Dict[str, dict]:
        with self.lock:
            return {h: self.notes[h].to_dict() for h in hashes if h in self.notes}

    def snapshot(self, pubkey: Optional[str] = None) -> Dict[str, dict]:
        """{hash: note_dict} de todo el DAG, o solo de las notas para `pubkey`."""
        with self.lock:
            return {h: n.to_dict() for h, n in self.notes.items()
                    if pubkey is None or n.pubkey == pubkey}

    def verify_integrity(self) -> List[Tuple[str, str]]:
        """Recorre TODO el DAG comprobando el encadenamiento por hash.

        Por cada nota verifica:
          (a) su hash recalculado coincide con el hash bajo el que está almacenada.
          (b) cada hash en `parents` existe y apunta a una nota cuyo hash recalculado
              también cuadra (referencia íntegra).

        Devuelve una lista de problemas como tuplas (tipo, detalle):
          ("corrupt", hash)            -> la nota almacenada bajo `hash` ya no hashea a `hash`.
          ("broken_link", "h -> p")    -> la nota `h` referencia a un padre `p` roto o ausente.
        Lista vacía => grafo íntegro.
        """
        problems: List[Tuple[str, str]] = []

        # (a) ¿Cada nota sigue hasheando a su clave?
        for stored_hash, note in self.notes.items():
            if note.compute_hash() != stored_hash:
                problems.append(("corrupt", stored_hash))

        # (b) ¿Cada referencia de padre sigue cuadrando?
        for stored_hash, note in self.notes.items():
            for p in note.parents:
                parent = self.notes.get(p)
                if parent is None:
                    problems.append(("broken_link", f"{stored_hash} -> {p} (padre ausente)"))
                elif parent.compute_hash() != p:
                    problems.append(("broken_link", f"{stored_hash} -> {p} (padre corrupto)"))
        return problems

    def descendants_of(self, h: str) -> List[str]:
        """Todos los hashes que tienen a `h` como ancestro (su 'abanico' aguas abajo).

        Útil para la demo: tras un tamper, estos son los enlaces que quedan rotos.
        """
        # Construimos la relación padre->hijos sobre la marcha.
        children: Dict[str, List[str]] = {}
        for hh, note in self.notes.items():
            for p in note.parents:
                children.setdefault(p, []).append(hh)

        out: List[str] = []
        stack = list(children.get(h, []))
        seen = set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            out.append(cur)
            stack.extend(children.get(cur, []))
        return out

    # ------------------------------------------------------------------ #
    # Ataque explícito (solo para la demo)
    # ------------------------------------------------------------------ #

    def tamper(self, h: str, new_content: str) -> None:
        """ATAQUE: reescribe el `content` de una nota SIN re-minar ni arreglar a los hijos.

        Existe ÚNICAMENTE para demostrar que verify_integrity() lo detecta: tras esto,
        la nota almacenada bajo `h` ya no hashea a `h` (queda "corrupt") y todas las
        referencias de sus descendientes hacia ella quedan rotas ("broken_link").
        """
        if h not in self.notes:
            raise KeyError(f"No existe la nota {h}")
        self.notes[h].content = new_content
        # Deliberadamente NO recalculamos el hash, NO re-minamos, NO reparamos hijos.

    # ------------------------------------------------------------------ #
    # Persistencia
    # ------------------------------------------------------------------ #

    def to_json(self, path: Optional[str] = None) -> str:
        """Vuelca el DAG a JSON. Si `path`, lo escribe; siempre devuelve la cadena."""
        data = {
            "difficulty": self.difficulty,
            "strategy": self.strategy,
            # Guardamos cada nota bajo su hash almacenado.
            "notes": {h: n.to_dict() for h, n in self.notes.items()},
        }
        s = json.dumps(data, indent=2, ensure_ascii=False)
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(s)
        return s

    @classmethod
    def from_json(cls, s: Optional[str] = None, path: Optional[str] = None) -> "NoteDAG":
        """Carga un DAG desde una cadena JSON o un fichero."""
        if path:
            with open(path, "r", encoding="utf-8") as f:
                s = f.read()
        if s is None:
            raise ValueError("Hay que pasar `s` o `path`.")
        data = json.loads(s)

        dag = cls(difficulty=data.get("difficulty", 3),
                  strategy=data.get("strategy", "uniform"))
        for h, nd in data["notes"].items():
            dag.notes[h] = Note.from_dict(nd)
            dag.child_count.setdefault(h, 0)
        # Recomputar child_count desde las relaciones de parents.
        dag.child_count = {h: 0 for h in dag.notes}
        for h, note in dag.notes.items():
            for p in set(note.parents):
                dag.child_count[p] = dag.child_count.get(p, 0) + 1
        return dag
