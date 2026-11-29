# Public Bulletin Board — PoC de un DAG de notas encadenadas por hash

Un DAG de notas con Proof of Work, y el **nodo** que lo sirve y lo replica en red (ver
[Modelo P2P](#modelo-p2p) y [API HTTP](#api-http)). El núcleo (`note.py`, `dag.py`,
`demo.py`) ilustra dos mecanismos del protocolo sin necesitar red:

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
  - `parse_note()` / `accept_note()` — validación e inserción de notas ajenas.
  - `to_json()` / `from_json()` — persistencia simple.
- `p2p.py` — `PeerStore` (peers y caducidad) y `Replicator` (bucle nodo↔nodo).
- `identity.py` — identidad TLS estable del nodo: certificado y clave autofirmados (EC P-256)
  creados una vez y reutilizados; pin SHA-256 de la SPKI y contraste con el certificado TLS.
- `main.py` — el nodo: API HTTP(S) en Flask.
- `tests/replication_test.py` — prueba de extremo a extremo con tres nodos reales.
- `tests/identity_test.py` — identidad estable, pin igual al de openssl, pins en `/peers`/`/register`.
- `demo.py` — narración de principio a fin (Parte A + Parte B).

## Cómo ejecutar

```bash
cd dag
python3 demo.py
```

La demo requiere solo Python 3 y su librería estándar (sin dependencias externas).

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

- Autenticación de peers y TLS verificado (ver [Limitaciones](#limitaciones-del-nodo)).
- Persistencia del DAG en el nodo: vive en memoria y se recupera de los demás.
- Mixnet, cover traffic, anonimato de red.
- Dificultad adaptativa del Proof of Work.
- **Firmas criptográficas reales** (el campo `pubkey` es un placeholder; en `note.py` se
  indica dónde encajaría la firma sobre el hash).
- Anclaje en una blockchain externa.
- **Ordenamiento total**: un DAG da orden **parcial**, no un orden lineal único.

## Modelo P2P

- **Los iPhones son pares.** Cada uno guarda su copia del DAG, mina sus propias notas y
  en la LAN hace además gossip con otros móviles (Bonjour).
- **Los nodos Python son pares públicos siempre encendidos.** Los móviles (tras NAT, solo
  conexiones salientes) se registran en uno, le empujan sus notas (`/putnotes`) y se bajan
  las que les faltan (`/inventory` + `/getnotesbyhash`).
- **Intercambio de peers, sin bootstrap único.** `/register` y `/peers` incluyen todos los
  nodos conocidos, así que desde cualquiera de ellos un móvil aprende todos y puede seguir
  si ese cae. Los nodos se replican entre sí.

| | peer `phone` | peer `node` |
|---|---|---|
| ¿El nodo lo llama? | Nunca (no sirve HTTP) | Sí, cada ~3 s |
| Sigue vivo | Repite `/register` cada ~30 s | Responde a las llamadas |
| Se olvida | 120 s sin heartbeat (`--phone-ttl`) | 5 fallos seguidos |
| Se identifica por | `node_id` (tras NAT las direcciones se repiten) | `addr` |

Cada vuelta (~3 s), por cada peer `node`, el nodo:

1. hace `POST /register` (se presenta y aprende los **nodos** que el otro conoce);
2. pide su `/inventory`, descarga con `/getnotesbyhash` lo que le falta (lotes de 50) y
   lo valida igual que en `/putnotes`.

La réplica es por **pull**: una nota metida en cualquier nodo llega a los demás en unos
segundos. Los teléfonos solo constan en el nodo donde se registran (no se copian entre
nodos). Un nodo conocido se anuncia hasta que se
poda; durante los 5 minutos siguientes se ignora si otro nodo lo menciona (para que no
resucite), salvo que él mismo dé señales de vida. El nodo de `-b` se reintenta siempre,
así que si vuelve (vacío), se reengancha la red y recupera las notas.

## Running the node for the iOS app

```bash
cd E2EE
./run_node.sh                               # HTTPS en el puerto 8000 (por defecto)
./run_node.sh -n 192.168.1.20               # anunciando la IP de la LAN
./run_node.sh --public-addr nodo.example.org:8000 -b otro.example.org:8000   # en un servidor
PORT=8001 ./run_node.sh -b localhost:8000   # segundo nodo, replica con el primero
./run_node.sh --http                        # HTTP plano, solo para depuración local
```

`run_node.sh` crea `E2EE/.venv`, instala `requirements.txt` (solo si cambió) y lanza
`python dag/main.py -p ${PORT:-8000} "$@"`. El certificado HTTPS es autofirmado
(`Fingerprint.ssl_context()` → `"adhoc"`), así que usa `curl -k`.

| Opción | Por defecto | Descripción |
|---|---|---|
| `-p`, `--port` | (obligatoria; la pone `run_node.sh`) | Puerto |
| `-n`, `--node-ip` | `localhost` | Host con el que **otros** llegan a este nodo. Entre máquinas hay que poner la IP de la LAN |
| `--public-addr` | `node-ip:port` | `host:port` que el nodo anuncia como suyo. En un servidor público (o tras NAT con redirección), la dirección alcanzable desde fuera |
| `-b`, `--boot-node` | — | `host:port` de un nodo al que registrarse |
| `-i`, `--node-id` | aleatorio | Identificador del nodo |
| `--phone-ttl` | `120` | Segundos sin `/register` antes de olvidar un móvil |
| `--http` | — | HTTP plano, al servir **y** al llamar a otros nodos (todos deben usar el mismo esquema) |

## API HTTP

`note_dict` = `{"content", "parents", "nonce", "timestamp", "pubkey"}` (`Note.to_dict()`).
El hash de una nota es el SHA-256 de su serialización canónica (`note.py`).

| Método | Ruta | Petición → respuesta |
|--------|------|----------------------|
| POST | `/addnote` | `{"to": "<64 hex>", "c": "<string>"}` → `{"hash": "<hash>"}` (el nodo mina) |
| GET | `/getnotesjson[?to=<hex>]` | → `{"notes": {hash: note_dict}}`, opcionalmente solo `pubkey == to` |
| GET | `/inventory` | → `{"hashes": ["<hex>", ...]}` |
| POST | `/getnotesbyhash` | `{"hashes": [...]}` → `{"notes": {hash: note_dict}}` (solo las que tiene) |
| POST | `/putnotes` | `{"notes": [note_dict, ...]}` → `{"accepted": [hash, ...], "rejected": n}` |
| GET | `/identity` | → `{"addr": "host:port", "node_id": "...", "pin_sha256": "<b64>"\|null}` (`null` con `--http`) |
| POST | `/register` | `{"addr": "host:port", "kind": "phone"\|"node", "node_id": "..."}` → `{"self": "host:port", "peers": [{"addr","kind","node_id"[,"pin_sha256"]}, ...]}` (sin el que llama). Un móvil sin listener alcanzable envía `"addr": "none"` |
| GET | `/peers` | → misma forma que `/register` |
| GET | `/addpeer?peer=host:port` | Añade un peer `node` (debug) |
| GET | `/getpeerstore`, `/getnotes`, `/getchilds`, `/` | Debug |

Reglas de `/putnotes` (notas **ya minadas** por quien las envía):

- Los cinco campos son obligatorios; `content` string de ≤ 64 KiB en UTF-8; `parents`
  lista de ≤ 8 hashes (64 hex en minúscula); `pubkey` `null` o 64 hex; `nonce` y
  `timestamp` enteros en `[0, 2^63)`. Los campos de más se ignoran.
- El nodo recalcula el hash y exige el PoW con su dificultad (3 ceros hex). No hay hash
  declarado: una nota alterada se rechaza porque su nuevo hash no cumple el PoW.
- Se guarda tal cual, sin re-minar. Es idempotente (`accepted` incluye las ya conocidas).
- Se admiten padres desconocidos; si llegan después, no cuentan como punta.

Errores: `400` si el cuerpo no tiene la forma esperada, `413` si pasa de 16 MiB (parte
los envíos grandes en varios lotes). `/addnote` aplica los mismos límites a `to` y `c`.

```bash
curl -k -X POST https://localhost:8000/addnote -H 'Content-Type: application/json' \
     -d "{\"to\":\"$(printf 'a%.0s' {1..64})\",\"c\":\"hola\"}"
curl -k https://localhost:8000/inventory
curl -k -X POST https://localhost:8000/register -H 'Content-Type: application/json' \
     -d '{"addr":"192.168.1.30:5000","kind":"phone","node_id":"iphone-1"}'
curl -k https://localhost:8000/peers
```

## Identidad y pin del nodo

- **Una sola clave por nodo.** La primera vez que arranca, el nodo crea un certificado
  autofirmado (EC P-256, SAN `localhost`/`127.0.0.1`, 10 años) y su clave privada (`0600`) en
  `dag/.node_identity/<puerto>/` (o `--identity-dir`). Esta carpeta está en `.gitignore`.
  En reinicios se reutiliza: el pin no cambia. Si faltan piezas o no se pueden leer, el
  arranque falla en vez de regenerar la clave (un cambio de clave rompería a los peers).
  Sustituye al `adhoc` de Werkzeug, que generaba un certificado nuevo en cada arranque.
- **Pin.** `pin_sha256` = base64( SHA-256( SubjectPublicKeyInfo DER ) ), formato HPKP. Se
  imprime al arrancar y se sirve en `/identity`. Equivale a:

  ```bash
  openssl x509 -in dag/.node_identity/8000/cert.pem -pubkey -noout \
    | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
  ```

- **Cómo llega a los peers.** Cada nodo, antes de replicar con un peer `node` (y cada 60 s),
  pide su `/identity`, lo contrasta con el pin del certificado TLS que realmente presenta
  (sin verificar la cadena) y lo guarda. `/peers` y `/register` incluyen `pin_sha256` en
  las entradas `node` (`null` mientras no esté verificado); las entradas `phone` no lo llevan.
  Los pins que llegan por gossip **no** se copian: solo cuenta lo verificado directamente.
- **Cambio de clave.** Si un nodo conocido presenta otra clave, se conserva el pin antiguo,
  se registra `presents a different key` y el fallo cuenta para la poda.
- **Límite.** El pin se aprende en el primer contacto (TOFU). Un MitM presente en ese primer
  contacto puede anunciar su propio pin. Un nodo podado que vuelve se trata como nuevo.

## Pruebas

```bash
cd E2EE
.venv/bin/python dag/tests/replication_test.py                    # puertos 8000-8003
.venv/bin/python dag/tests/identity_test.py                       # puertos 8200-8204
.venv/bin/python dag/tests/replication_test.py --base-port 18000  # si 8000 está ocupado
.venv/bin/python dag/tests/replication_test.py --http             # en HTTP plano
```

Levanta tres nodos, comprueba réplica, `/putnotes`, registro y caducidad de móviles
(con `--phone-ttl 4`), `--public-addr` e intercambio de peers (con un cuarto nodo en el
puerto base + 3), caída y vuelta del bootstrap, y los detiene al terminar.

## Limitaciones del nodo

- La API **no está autenticada**: cualquiera en la red puede publicar notas (pagando el
  PoW) o registrar direcciones, incluida una dirección `node` arbitraria a la que el
  nodo intentará llamar.
- Las llamadas entre nodos no verifican la cadena del certificado (`verify=False`). El
  pin sí se contrasta con el certificado presentado, pero solo en el primer contacto y
  cada 60 s, no en cada petición.
- El DAG vive en memoria, sin límite de tamaño; `/inventory` lo lista entero.
