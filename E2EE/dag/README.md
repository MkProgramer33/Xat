# Public Bulletin Board — PoC de un DAG de notas encadenadas por hash

Prueba de concepto **del PROTOCOLO**, no de un sistema de red. Todo corre en local, en
un solo proceso, sin P2P ni networking. El objetivo es ilustrar dos mecanismos:

1. **Inmutabilidad por encadenamiento de hashes**: el hash de una nota incluye los
   hashes de sus padres, así que alterar una nota antigua rompe las referencias de toda
   su descendencia.
2. **Crecimiento del grafo por selección de DOS puntas (tips)**: cada nota nueva
   referencia `k=2` puntas. El efecto es **converger la anchura del DAG** (mantener
   acotado el número de puntas) en lugar de dejar que el grafo se fragmente en ramas
   paralelas inconexas.

## Las dos metáforas

- **Sello de cera** 🕯️ — El pasado queda *cementado por el futuro que se apoya en él*.
  Cada nota nueva imprime el hash de sus padres en su propia huella; cuantos más
  descendientes cuelgan de una nota, más "sellada" queda. Reescribir una nota antigua
  obligaría a re-minar todo lo que vino después.
- **Agarrarse a dos puntas** 🧵 — Cada nota *cose dos puntas sueltas y se convierte en
  una sola punta nueva*. Por eso el grafo **converge** (las puntas no proliferan) en vez
  de **deshilacharse** (lo que pasa con `k=1`, donde cada nota deja casi tantas puntas
  como había).

## Aclaración importante sobre `k=2`

`k=2` **no limita cuántas notas se publican** — eso lo deciden los usuarios y el DAG las
acepta todas. Lo que `k=2` controla es la **anchura del grafo**, es decir, el número de
*puntas* (notas que nadie referencia todavía). Cada nota consume 2 puntas y produce 1, de
modo que el conteo de puntas tiende a reducirse/estabilizarse en lugar de crecer sin
control. La Parte B de la demo mide exactamente esta dinámica y la contrasta con `k=1`.

> Matiz del modelo: la dinámica de puntas solo aparece con **concurrencia**. Si las notas
> se añadieran estrictamente de una en una, cada una consumiría la única punta y produciría
> otra, y el conteo nunca pasaría de 1. La demo simula que varias notas se emiten "a la vez"
> y eligen padres sobre la **misma foto de puntas** (rondas), como ocurriría en un tablón real.

## Ficheros

- `note.py` — modelo de datos `Note` + **hashing determinista** (serialización canónica:
  `json` con `sort_keys`, separadores fijos, `parents` ordenados, `utf-8`).
- `dag.py` — clase `NoteDAG` con los tres mecanismos:
  - Encadenamiento por hash + `verify_integrity()`.
  - Proof of Work: `mine()` / dificultad como nº de ceros hex iniciales.
  - Selección de dos puntas: `get_tips()`, `select_parents(k)`, `tip_count()`.
  - `tamper()` — ataque explícito (solo para demostrar la detección).
  - `to_json()` / `from_json()` — persistencia simple.
- `demo.py` — narración de principio a fin (Parte A + Parte B).

## Cómo ejecutar

```bash
cd dag
python3 demo.py
```

Requiere solo Python 3 y su librería estándar (sin dependencias externas).

La demo imprime:

- **Parte A (inmutabilidad)**: crea ~8 notas, dibuja el DAG en ASCII, verifica integridad
  (lista vacía), aplica `tamper()` a una nota antigua y vuelve a verificar, mostrando la
  nota corrupta y los enlaces rotos aguas abajo.
- **Parte B (convergencia)**: publica ~50 notas con `k=2` y con `k=1`, registrando
  `tip_count()` tras cada alta, y muestra (sparkline + tabla) cómo `k=2` estabiliza el nº
  de puntas mientras `k=1` lo dispara.

## Estrategias de selección de puntas

- `"uniform"` (por defecto): elige las 2 puntas al azar uniforme.
- `"weighted"`: pondera por "respaldo" (tamaño del cono pasado de cada punta), prefiriendo
  puntas con más historia detrás para favorecer aún más la convergencia.

```python
NoteDAG(difficulty=2, strategy="weighted")
```

## Fuera de alcance (trabajo futuro)

Este PoC **no** implementa (y solo se mencionan como evolución natural):

- Networking / P2P / gossip.
- Mixnet, cover traffic, anonimato de red.
- Dificultad adaptativa del Proof of Work.
- **Firmas criptográficas reales** (el campo `pubkey` es un placeholder; en `note.py` se
  indica dónde encajaría la firma sobre el hash).
- Anclaje en una blockchain externa.
- **Ordenamiento total**: un DAG da orden **parcial**, no un orden lineal único.

## Running the node for the iOS app

Un único nodo local que sirve la API que usa el middleware de la app iOS:

```bash
cd E2EE
./run_node.sh                 # HTTPS en el puerto 8000 (por defecto)
PORT=8001 ./run_node.sh       # otro puerto
./run_node.sh --http          # HTTP plano, solo para depuración local
```

`run_node.sh` crea `E2EE/.venv`, instala `requirements.txt` (solo si cambió) y lanza
`python dag/main.py -p ${PORT:-8000} "$@"`. El certificado HTTPS es autofirmado
(`Fingerprint.ssl_context()` → `"adhoc"`), así que usa `curl -k`.

Endpoints:

| Método | Ruta | Descripción |
|--------|------|-------------|
| POST | `/addnote` | Body `{"to": "<64 hex>", "c": "<string>"}` → `{"hash": "<hash>"}` (200) |
| GET | `/getnotesjson` | `{"notes": {<hash>: {content, parents, nonce, timestamp, pubkey}}}` |
| GET | `/getnotesjson?to=<hex>` | Igual, filtrando por `pubkey == to` |
| GET | `/getnotes`, `/getchilds`, `/getpeerstore`, `/addpeer?peer=` | Debug |

Ejemplo:

```bash
curl -k -X POST https://localhost:8000/addnote -H 'Content-Type: application/json' \
     -d '{"to":"aa11...(64 hex)","c":"hola"}'
curl -k https://localhost:8000/getnotesjson
curl -k "https://localhost:8000/getnotesjson?to=aa11...(64 hex)"
```
