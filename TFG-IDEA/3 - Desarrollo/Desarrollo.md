-- --
Me he dado cuenta de que el concepto que quiero desarrollar es mucho más complejo de lo que tenia en mente. 

Siendo completamente sinceros, sabía que quería hacer algo nuevo y que esto me viene demasiado grande, aún más con el tiempo que le he dedicado.

Ahora no me queda otra que desarrollar algo simple pero funcional. Algo que pueda defender de alguna forma. 

En un leguaje simple que pueda utilizar cómo Python y no un lenguaje nuevo cómo rust. 

Vamos a desarrollar por capas empezando por la más fácil. 

No se ni siquiera que es lo que estoy haciendo pero lo que sé es que no esperan demasiado de mi. 

Por lo que hacer algo funcional, debería servir. 
-- --

Empecemos por la parte visual. 

Hagamos las cosas simples. 

Iremos bajando poco a poco.


-- --

## Día 1
Inicio del proyecto empezando por la parte gráfica usando Node.js.

Anotado. Resumen de las dos decisiones nuevas:

    1. Login fuera de la TUI (pre-launch CLI)

    El flujo queda así:

    $ npm start
    TFG Chat — login
    Usuario: alice
    Contraseña: ********

    [1] Abrir TUI
    [2] Salir
    > 1

    Implicación práctica: 
    - El prompt de login/signup se hace con readline o prompts/enquirer en una
    pantalla previa, sin blessed.
    - Solo cuando la auth contra el core Java responde OK (POST /auth/login →
    sessionToken + fingerprint), se ofrece la opción de lanzar la TUI.
    - La TUI arranca ya con el sessionToken y el fingerprint propio inyectados —
    no necesita pantalla de login dentro.
    - Esto simplifica el código de la TUI: blessed solo se encarga del chat.

    2. Almacenamiento local de chats y grupos

    El core Java guarda en disco:
    - El keystore cifrado (clave privada + passphrase derivada).
    - El histórico de mensajes en claro (después de descifrar). Esto es lo que
    GET /messages lee.
    - La lista de contactos / conversaciones con sus apodos locales.
    - La lista de grupos a los que perteneces (cuando lleguemos a grupos), con
    sus claves de grupo y miembros.

    Esto encaja con el modelo bulletin-board: la cadena solo tiene ciphertext
    público; el "estado" legible vive solo en tu máquina. Si pierdes la
    passphrase o el disco, pierdes el histórico legible aunque los blobs sigan en
     la chain. 

    Formato razonable para el TFG: SQLite (vía JDBC en Java) o ficheros JSON
    planos por conversación bajo ~/.tfg-chat/. SQLite es más limpio para queries
    como "dame mensajes con peer X desde id Y".
    
    Ajuste mínimo del contrato HTTP que ya propuse:
    - Añadir GET /conversations → devuelve la lista de peers con los que tienes
    histórico local + apodo + último mensaje + lastSeenId. La TUI lo usa para
    pintar la sidebar al arrancar.
    - GET /messages?peer=...&since=... sigue igual — sirve los mensajes que el
    core tiene almacenados en local, no consulta la chain en cada llamada.

    Cuando el agente principal retome esto debería:
    1. Quitar la idea de pantalla de login dentro de blessed.
    2. Añadir un src/login.js (o similar) que haga el prompt y el handshake antes
     de cargar src/index.js.
    3. Añadir getConversations() a client/src/api.js junto a los otros 4 métodos.

Anotado. Resumen de las dos decisiones nuevas:

    1. Login fuera de la TUI (pre-launch CLI)

    El flujo queda así:

    $ npm start
    TFG Chat — login
    Usuario: alice
    Contraseña: ********

    [1] Abrir TUI
    [2] Salir
    > 1

    Implicación práctica: 
    - El prompt de login/signup se hace con readline o prompts/enquirer en una
    pantalla previa, sin blessed.
    - Solo cuando la auth contra el core Java responde OK (POST /auth/login →
    sessionToken + fingerprint), se ofrece la opción de lanzar la TUI.
    - La TUI arranca ya con el sessionToken y el fingerprint propio inyectados —
    no necesita pantalla de login dentro.
    - Esto simplifica el código de la TUI: blessed solo se encarga del chat.

    2. Almacenamiento local de chats y grupos

    El core Java guarda en disco:
    - El keystore cifrado (clave privada + passphrase derivada).
    - El histórico de mensajes en claro (después de descifrar). Esto es lo que
    GET /messages lee.
    - La lista de contactos / conversaciones con sus apodos locales.
    - La lista de grupos a los que perteneces (cuando lleguemos a grupos), con
    sus claves de grupo y miembros.

    Esto encaja con el modelo bulletin-board: la cadena solo tiene ciphertext
    público; el "estado" legible vive solo en tu máquina. Si pierdes la
    passphrase o el disco, pierdes el histórico legible aunque los blobs sigan en
     la chain. 

    Formato razonable para el TFG: SQLite (vía JDBC en Java) o ficheros JSON
    planos por conversación bajo ~/.tfg-chat/. SQLite es más limpio para queries
    como "dame mensajes con peer X desde id Y".
    
    Ajuste mínimo del contrato HTTP que ya propuse:
    - Añadir GET /conversations → devuelve la lista de peers con los que tienes
    histórico local + apodo + último mensaje + lastSeenId. La TUI lo usa para
    pintar la sidebar al arrancar.
    - GET /messages?peer=...&since=... sigue igual — sirve los mensajes que el
    core tiene almacenados en local, no consulta la chain en cada llamada.

    Cuando el agente principal retome esto debería:
    1. Quitar la idea de pantalla de login dentro de blessed.
    2. Añadir un src/login.js (o similar) que haga el prompt y el handshake antes
     de cargar src/index.js.
    3. Añadir getConversations() a client/src/api.js junto a los otros 4 métodos.

-- --

Tengo una UI chimba que he de arreglar en algún momento. Pero ahora voy a empezar por hacer el backend de Java que almacene la información en local.

-- --


Día dos, a tomar por culo todo y lo hacemos en python el backend.


-- ---


Lo que ves **ya está en UTF-8** — eso no es un problema de codificación, es **percent-encoding (RFC 3986)**. Cuando una URL contiene

  caracteres no seguros (espacios, comillas, llaves…), requests / el cliente HTTP los escapa: " " → %20, " → %22, etc. El servidor

  los desescapa antes de que tú leas request.args.get('block'), así que el JSON llega intacto. No hay nada corrupto.

  

  Lo que **sí** es un problema real, y por eso lo notas, es **arquitectónico**: estás transportando el bloque entero en la _query string_ de

  un GET. Es lo que hace Blockchain.broadcast_block:

  

  url = f'http://{peer}/addblock?block={jsonpickle.encode(block)}'

  requests.get(url)

  

  Consecuencias cuando metas ciphertext real:

  1. **Límite de longitud de URL** (~8 KB en muchos servidores, menos en routers/proxies). Un bloque con varios mensajes cifrados lo

  revienta.

  2. **El bloque entero acaba en los logs de acceso** de Flask y de cualquier proxy en medio — justo lo que no quieres en un sistema

  E2EE, aunque el contenido vaya cifrado.

  3. **Binarios** (bytes de cifrado/firmas) tendrías que pasarlos por base64 _además_ de la URL-escape, doblando tamaño.

  

  La forma correcta es **POST con cuerpo JSON** para los endpoints que llevan payload grande (/addblock, y conviene también /addtx

  cuando lleve ciphertext). /addpeer, /getmempool, etc., siguen bien como GET.

  

  ¿Quieres que haga el cambio? Sería:

  

  - main.py: /addblock y /addtx con methods=['POST'], leyendo request.get_json().

  - blockchain.py: broadcast_block con requests.post(url, json={'block': jsonpickle.encode(block)}).

  - Pequeño cliente equivalente para addtx con curl -X POST -H 'Content-Type: application/json' -d '{...}', que actualizaría en

  RUN.md.





```
{"py/object": "msgblock.MsgBlock", "index": 5, "miner": "validator-0", "timestamp": "05/16/2026, 15:42:08", "proof": 86496, "prev_hash": "68b3d96dfdf8480733e2a17a3a12f0842789af6b48f1b063fddf3052bf0123ea", "msg": [{"py/object": "transaction.Transaction", "sender": "<pubkeyA>", "to": "<pubkeyB>", "msg": "<ciphertext>"}, {"py/object": "transaction.Transaction", "sender": "<pubkeyA>", "to": "<pubkeyB>", "msg": "<ciphertext>"}, {"py/object": "transaction.Transaction", "sender": "<pubkeyA>", "to": "<pubkeyB>", "msg": "<ciphertext>"}, {"py/object": "transaction.Transaction", "sender": "<pubkeyA>", "to": "<pubkeyB>", "msg": "<ciphertext>"}, {"py/object": "transaction.Transaction", "sender": "<pubkeyA>", "to": "<pubkeyB>", "msg": "<ciphertext>"}]
```

--- --


> [!note] El tiempo de minado
> El tiempo de minado determinare que ha de ser de un minuto, puede que 30 segundos.
> Esto al final va en contra del concepto de "instant messaging" pero de todas maneras esa definición la puedo cambiar yo y defender cómo semi "instant" haciendo que la gente no deba estar pegada al móvil ni enviar mensajitos de 3 palabras


>[!note] Objetivo del proyecto
>De todas formas al tiempo de minado, puedo encararlo de cara a un sistema que no es vulnerable a ataques de red global o cómo se llame, haciendo ver que la implementación que he hecho con Dokers y demás, estudar cómo interactuan la una con la otra y ver que se puede ver en la red.





### Signal protocol

![[Screenshot 2026-05-16 at 17.26.30.png]]


![[Screenshot 2026-05-16 at 18.49.38.png]]


La dirección ha de ser encriptada con la llave cambiante X3DH, de esta manera el receptor ha de desencriptar todos los objetivos pero la direccion es cambiante siempre. 

Hay que definir que solo estamos usando el DH ratchet y el Double ratchet.

El detalle feo es que para el initial_recv_addr de Alice y Bob necesitas conocer la pubkey inicial del otro _antes_ de empezar — eso es exactamente lo que resuelve X3DH. ¿Quieres que escriba este test (con el bootstrap mockeado por ahora) para que tengas un punto de partida verificable antes de enchufar X3DH?

Tu esquema, además de unlinkable por mensaje, **disuelve el problema de la primera dirección**: la chain key avanza

  determinísticamente en ambos lados, incluso a través de rotaciones del DH (la rotación reinicia la chain key con un valor nuevo

  derivado del nuevo RK, pero ambos peers lo derivan igual). Por dirección, las message keys forman una secuencia perfecta y

  lockstep — Bob siempre puede precomputar el tx.to del siguiente mensaje de Alice antes de que llegue. No hay momento donde le

  falte información.


-- --


Vale. Antes de tirar voy a anclar el plan porque hay una sutileza que aún no resuelve este cambio (y es honesto que la marquemos

  en código en vez de hacerme el sueco):

  

  **Lo que SÍ resuelve usar la message key:**

  - Mensajes consecutivos en la misma cadena tienen tx.to distintos en la blockchain (mk avanza por mensaje). **Ese es el punto que** 

  **faltaba.**

  - Dentro de una cadena, emisor y receptor caminan en lockstep, así que el receptor precomputa el siguiente tx.to y lo encuentra

  exacto.

  **Lo que NO resuelve (y por eso necesitas la bootstrap address):**

  - El **primer mensaje de cada nueva cadena DH**. Cuando alguien rota su DH, la chain key se reinicia con un valor nuevo derivado del

  nuevo RK — y el receptor solo conoce ese nuevo RK _después_ de decodificar el primer mensaje de la cadena nueva (porque la pubkey

  nueva viaja en su header). Chicken-and-egg sigue ahí, solo que ahora a granularidad de rotación de DH en vez de por mensaje.

  **Solución pragmática para el PoC:** la **primera** transacción de cada cadena nueva usa una _bootstrap address_ derivada de SK (o del

  último RK conocido). Después de la primera, todas las demás de esa cadena se derivan de la message key. Lo dejo cableado para el

  primer mensaje en cada dirección al inicio de la sesión; el caso "rotación a mitad de sesión" queda como TODO claramente marcado.

> [!warning] Todo
> El broadcast del bloque a minar no se esta haciendo, esto es un error, todos los peers seberian ponerse a minar a la vez.



Now I understand, the DH generates the new receiving chain key and the sending chain key. Correct me if I'm wrong but

  since Alice revieves Bob's pk, and generates the sending chain key that means that bob now needs the Pk of alice to generate 

  the revieving chain and alice will now have to use the
-- --


>[!warning] Blockchain
>Hay que mejorar el minado de la blockchain ya que si ambos minan el mismo bloque ambos lo suben con todo lo que conlleva. Se generaria un fork dependiendo de si es exactamente en el mismo instante.



Voy a cablearlo. Cambios necesarios:

  

  1. **ratchet.py**: añadir estado "pending" (DHs/CKs/RK nuevos cacheados pero no activos). _dh_ratchet_step ya no rota inmediatamente:

  si era el primer step (Bob inicial), activa al momento; si no, deja en pending. encrypt activa el pending después de cifrar (el

  mensaje recién emitido fue la transición).

  2. **sbkProtocol.py**: la lógica de address se simplifica — tx.to = HMAC(mk_actual, "addr"), bundle.next_address = HMAC(mk_siguiente, 

  "addr"). Receptor confía en bundle.next_address (no precomputa nada cruzando cadenas).

  3. **test_protocol.py**: ya no necesita el alice._recv_addr = bob.my_send_addr mágico — el bundle lo arregla solo.

  

⏺ Reading **1** file… (ctrl+o to expand)

  ⎿  protocol/ratchet.py

  

⏺ **Write**(protocol/ratchet.py)


  **3. Cuidado con la afirmación "no viajan llaves públicas".**

  Las **privadas** no viajan ni en Signal ni aquí (en ninguno deberían). Las **públicas** sí viajan: en Signal van en el header de cada

  mensaje, en plaintext (cifrado a nivel transporte por TLS al servidor, pero visibles para el servidor). En **nuestra** implementación,

   mira pack(header, ciphertext) en ratchet.py:140: los primeros 32 bytes de Transaction.msg son la header.dh literal. Quien escanee

   la cadena ve esas 32 bytes en cada tx. Las stealth addresses rotan por mensaje (HMAC del mk), pero **mensajes de la misma época DH** 

  **comparten header.dh**, así que un observador puede agrupar txs por "misma época". Eso es un leak real. Signal tiene una extensión

  opcional ("Header Encryption") que cifra el header con otra subclave para evitar esto; podríamos añadirlo más adelante. Para el

  PoC me parece honesto dejarlo como limitación documentada y centrarnos en la rotación diferida primero.


>[!warning]
> **Limitación que sigue pendiente, ya documentada en el docstring**: la header.dh viaja en plaintext (primeros 32 bytes de tx.msg), así
   que un observador externo puede agrupar txs por época DH. Las stealth addresses dan unlinkability por mensaje pero no por época.
  Solución futura: extensión "Header Encryption" del spec Signal — el header se cifra con una subclave del root. Es un añadido para
  otra iteración.




 -- --


**El objetivo** nuestro objetivo va a ser hacer un estudio de lo que representa un control global de la red. Con lo que hemos desarrollado y lo que queda de "fingerprinting" vamos a hacer diferentes test reales de cómo podemos ver y que podemos ver en una red controlada por un único sistema centralizado "big corpo".

Lo siguiente sería desarrollar los dockers necesarios y una forma de visualizar los datos. 
Puede que no consiga un sistema demasiado gráfico pero al menos los datos sí que se cómo conseguirlos.

La fase de ese estudio supongo que lo dejo a más adelante ahora la prioridad sería establecer lo que llamo

**EL SISTEMA**

Que es el entorno de estudio con los dockers y los usuarios.

-- --

Lo que estás resolviendo no es "qué capa de transporte uso" sino **"cómo hago que el tráfico de mi app sea indistinguible de cualquier otro tráfico de la red, e idealmente de cualquier tráfico HTTPS genérico"**.



-- --

Ranking de opciones:
1. **Streamlit / Plotly Dash** (recomendado) — Python, encaja con stack actual, ~200 líneas, WebSocket para updates vivos
2. **NetworkX + matplotlib** — Post-hoc para figuras del TFG en calidad publicación
3. **Mermaid generado por script** — Secuencias concretas embebidas en el informe (≤30 nodos)
4. **Wireshark/tshark** — Imprescindible para fingerprinting de paquetes individuales
5. **Grafana + Prometheus** — Más profesional pero overhead. Bueno para demo en vivo durante la defensa
6. **Gephi** — Sólo para figura espectacular post-hoc

> [!tip] La idea clave que vende el TFG
> Mostrar la misma traza desde múltiples perspectivas adversariales lado a lado:
> 
> `[Vista usuario legítimo] | [Vista ISP local] | [Vista GPA]`
> 
> Los tres paneles actualizándose en paralelo cuando los clientes hablan. Demuestra visceralmente la propiedad de privacidad.

### Métricas para el capítulo de evaluación

**Anonimato:**
- Entropía del conjunto de sospechosos por mensaje (ideal: log₂(N) bits)
- Tasa de identificación correcta por clasificador adversarial (Random Forest sobre features de tráfico)
- k-anonymity efectivo

**Coste:**
- Bandwidth overhead absoluto y relativo (con/sin padding, con/sin cover)
- Latencia end-to-end
- CPU/memoria validador y cliente

**Éxito de ataque (visión adversario):**
- Cluster purity al asociar txs al mismo emisor
- Precisión detectando inicio/fin de conversaciones
- Accuracy clasificador app vs HTTPS genérico

Cada métrica → tabla con/sin defensas × tipo de adversario.

### Adversary models a definir explícitamente

1. **Local passive** — Ve tráfico de una red host-X. ISP cooperando con autoridad local
2. **Partial passive** — Ve tráfico de k hosts de N. Coalición de ISPs
3. **Global Passive Adversary (GPA)** — Ve TODO el tráfico. Modelo NSA/PRISM
4. **Active adversary** (opcional, fuera de scope inicial) — Puede inyectar, retrasar o tirar paquetes

Narrativa del TFG: el bulletin board hace que estos adversarios converjan en capacidad observacional → no hay ventaja por ser GPA, porque todos ven los bloques completos. El fingerprinting es el último canal lateral que queda, y aquí lo cerramos.

### Ataques específicos a probar

- **Statistical disclosure attack**: durante T tiempo, mirar qué txs entran cuando Alice está online → inferencia bayesiana sobre destinatarios probables
- **Intersection attack**: intersectar conjuntos de "usuarios online" a lo largo de sesiones para reducir candidatos
- **Flow correlation**: timing + size matching entre tráfico de salida en host-A y txs en mempool
- **Application fingerprinting**: clasificador ML sobre features estadísticas — ¿distingue mi app de HTTPS genérico?
- **Epoch clustering (mi leak)**: agrupar txs por header.dh visible → linkability por época. Sólo se cierra con Header Encryption

> [!warning] Limitación honesta a documentar
> Mi sistema no protege contra coacción out-of-band ni correlación de meta-metadatos (hora del día, frecuencia agregada). Límites teóricos de mixnets de baja latencia.

-- --

****La randomización te hace más distinguible, no menos**.**

- **No cambies a "raw TCP"**. Sigues con HTTPS pero uniformizas headers + JA3 + padding. El problema no es la capa, es la falta de uniformidad de tu cliente.
- **El tiempo de minado es feature, no bug**. Defiéndelo como batching de mixnet. Esto te da continuidad teórica con Loopix/Session.
- **Tres niveles de anti-fp opcionales**: padding+headers, cover traffic con stealth addresses, y mixing temporal. Los validadores no se enteran porque todos producen txs en el formato canónico.
- **Topología docker realista**: bridges por "host"/"ISP" en lugar de todos peers en un bridge plano. `tc netem` para condiciones realistas.
- **Adversarios como perfiles**, no como un container. La gracia es comparar qué ve cada uno sobre **la misma traza**.
- **Sobre Mermaid**: tu intuición es razonable para diagramas estáticos del informe final, pero pésima para análisis en vivo. Recomiendo Plotly Dash o Streamlit para el dashboard, y Mermaid generado por script sólo para sequence diagrams pequeños que vayan al PDF.
- **El "killer view"** que hace que tu TFG destaque: tres paneles lado a lado mostrando lo que ve cada tipo de adversario sobre la misma simulación. Demuestra visceralmente que el GPA no tiene ventaja sobre un usuario.
- **Define métricas cuantitativas** (entropía, k-anon, cluster purity) y produce tablas comparativas. Sin esto, los resultados son anecdóticos y no defendibles.

¿Cuál de estos puntos quieres profundizar primero? Por mi experiencia con TFGs de este tipo, te diría que el orden óptimo es: **(1) implementar Header Encryption** (criptográficamente lo más jugoso y ya tienes el design space mapeado) → **(2) montar el docker-compose con los tres perfiles** → **(3) script de captura+análisis con pyshark** → **(4) dashboard básico con Streamlit** → **(5) iterar añadiendo cover traffic y mixing temporal**.


--- --


- **Profiles de docker-compose** → controlan qué adversarios se despliegan (`gpa`, `local-adv`, `full-adv`).
- **Variable de entorno** `ANTI_FP_LEVEL=0|1|2|3` → controla el comportamiento de los clientes.

Con esto, las combinaciones son 4 × 4 = 16 escenarios, no 3. Y todos salen de la misma infraestructura.

Voy a construirlo:Ahora creo los archivos uno a uno. Empezamos por el corazón del setup, el `docker-compose.yml`:Ahora el Dockerfile del nodo (validator o client; misma imagen, distinto rol vía env var):Ahora el adversario. Esta es la parte más interesante porque es donde reside la lógica de captura:Ahora los scripts de orquestación y un `.env` de ejemplo:Y por último, un README que explica todo el setup y los gotchas:Ahora verifico la sintaxis YAML del compose y empaqueto todo para que lo puedas descargar:Te resumo cómo está organizado y los puntos donde quiero que prestes especial atención.

## Lo que te he montado

**Topología de red** (lo más importante de entender):

```
                ┌──────────────────────────────────┐
                │   tfg-internet  (172.30.0.0/24)  │
                └──┬───────────┬───────────┬───────┘
                   │           │           │
              validator-a  validator-b  validator-c   ← cada validator está en
                   │           │           │             DOS redes a la vez
              ┌────┴───┐  ┌────┴───┐  ┌────┴───┐
              │tfg-host│  │tfg-host│  │tfg-host│
              │   -a   │  │   -b   │  │   -c   │      ← redes locales aisladas
              └────┬───┘  └────┬───┘  └────┬───┘
                   │           │           │
              client-a    client-b    client-c        ← clientes solo en su red local
```

- **Validators** están en `host-X-net` (ven a sus clientes locales) Y en `internet` (se sincronizan entre sí). Esto modela un nodo P2P bien conectado.
- **Clientes** están solo en su `host-X-net`. Para llegar al exterior pasan por su validator local. Modelo realista de "usuario doméstico tras NAT".
- **GPA** está conectado a las 4 redes simultáneamente. Captura en `any` (pseudo-interfaz Linux que agrega todas).
- **adv-local-X** está solo en `host-X-net`. Sólo ve tráfico de ese segmento.

## Lo que tienes que ajustar antes de arrancar

Tres cosas, todas las dejé marcadas en el README:

1. **El path al código fuente** en `docker-compose.yml` (`../:/app/code:ro`). Asume que pones la carpeta `system/` dentro de tu repo. Si no, ajusta.
    
2. **Cómo arranca tu app** en `node/entrypoint.sh`. La línea es:
    
    ```sh
    exec python -u main.py --role validator --port 5000
    ```
    
    Cámbiala a como arranque tu Flask. Si no diferencias validator/client por flag, hazlo ahora — necesitas esa distinción.
    
3. **Tu código Python tiene que leer estas env vars** al arranque:
    
    - `ROLE`, `HOST_ID`, `PEER_VALIDATORS` (validators), `LOCAL_VALIDATOR` (clientes), `ANTI_FP_LEVEL` (clientes).

## Cómo arrancarlo

```bash
cd system/
cp .env.example .env
./scripts/up.sh dev          # primer arranque, 1+1 por host, sin adversarios
```

Esto te valida que la red se forma. Si funciona, escalas:

```bash
./scripts/up.sh gpa          # 5 validators + 9 clients por host, GPA mirando
```

## Decisiones de diseño que conviene que entiendas

**Por qué un único container GPA conectado a todas las redes en lugar de mirror ports:** Docker no permite hacer port mirroring entre bridges sin trucos con `iptables -j TEE` o setups con OVS. Conectar el container a todas las redes es funcionalmente equivalente desde el punto de vista observacional y mucho más simple. La pega: el GPA "consume" una IP en cada subnet, pero no genera tráfico (solo escucha).

**Por qué `tcpdump -C 100 -W 10`:** captures rotando cada 100MB hasta 10 ficheros. Con 9 clientes hablando + minado, llenas un GB en pocos minutos. Si tus experimentos son cortos, puedes quitar la rotación.

**Por qué `tc` en el entrypoint y no en el host:** queremos que cada container tenga su propia latencia configurable. Si lo pusieras en el host con tc clasificando por IP, sería más eficiente pero perderías la posibilidad de tener latencias distintas por servicio (validators rápidos, clientes lentos).

**Por qué `ANTI_FP_LEVEL` no es un profile de docker-compose:** porque es ortogonal a qué adversarios despliegas. Si lo metiese como profile, no podrías combinar "anti-fp=2 + sólo GPA" vs "anti-fp=2 + sólo locales", que es exactamente la comparativa que vas a necesitar para evaluar.

## Siguientes pasos lógicos

Una vez que veas que `./scripts/up.sh dev` levanta los containers y se hablan, los pasos en orden serían:

1. Generar tráfico real entre clientes (scriptable: cada cliente envía N mensajes con T segundos de jitter aleatorio entre ellos).
2. Capturar 5-10 minutos con `./scripts/up.sh gpa` en modo baseline.
3. Mirar la pcap con Wireshark para ver qué se distingue visualmente.
4. Empezar a implementar el Nivel 1 de anti-fingerprinting (padding + headers normalizados) en tu cliente Python.
5. Volver a capturar y comparar.

¿Quieres que sigamos por el script generador de tráfico (para que los clientes hablen automáticamente durante los experimentos) o prefieres primero ajustar tu código Python para que lea las env vars y arranque dentro del container?


En tu modelo _bulletin-board_, la cadena ya es pública: el contenido de tx.msg es ciphertext E2EE y tx.to es una stealth address. Lo

   único que HTTPS te oculta frente a un observador pasivo es:

  - A qué validador te conectas (su IP la ve igual).

  - La forma del JSON ({"to": ..., "msg": ...}) — que con tráfico suficiente se infiere.

  - Cabeceras HTTP del cliente (User-Agent de requests, etc.).

  **No protege contra el validador**, que es quien ve el tx.to plaintext y puede correlacionar tu IP con tu stealth address.


**¿Qué esquema de padding uso?**

  

❯ 1. **Padmé (Recommended)**          ┌──────────────────────────────────────────────┐
  2. Buckets potencia de 2        │ msg=80B   → 80B   (sin padding hasta umbral) │
  3. Tamaño fijo                  │ msg=200B  → 224B  (+12%)                     │
                                  │ msg=500B  → 512B  (+2.4%)                    │
                                  │ msg=1000B → 1024B (+2.4%)                    │
                                  │ msg=2000B → 2048B (+2.4%)                    │
                                  │                                              │
                                  │ worst-case overhead: 11.1%                   │
                                  │ leaks: ~log log n bits                       │
 └──────────────────────────────────────────────┘

  

                                  Notes: _press_ _n_ _to_ _add_ _notes_



```
				┌─────────────────────────────────────────────────┐
                │              tfg-internet (red plana)           │
                │                                                 │
                │   v-a-1  v-a-2  v-a-3  ←  todos los nodos       │
                │     ●      ●      ●        son iguales:         │
                │   c-a-1  c-a-2  c-a-3      una IP, un papel,    │
                │     ●      ●      ●        cero pistas          │
                │                            topológicas          │
                │   v-b-1  c-b-1  ...                             │
                │     ●      ●                                    │
                └─────────────────────────────────────────────────┘
                          ↑              ↑
                       [GPA]         [adv-local-A]
                       ve todo       ve solo IPs del host A
                                     (filtro BPF, no aislamiento)
```



- [x] Padding
- [x] Personificación de google chrome
- [x] TLS


**TODO**
Docker
Graph

y empecamos con el testing

De hecho antes tengo que empezar con la entrega de este domingo

```mermaid
sequenceDiagram
    participant C as Cliente A
    participant V1 as Validador 1 (mining)
    participant V2 as Validador 2 (mining)
    participant V3 as Validador 3 (listening)

    C->>V1: POST /addtx (ciphertext)
    V1->>V2: broadcast tx → mempool
    V1->>V3: broadcast tx → mempool
    Note over V1,V2: ambos minan en paralelo
    V2->>V2: encuentra proof
    V2->>V1: POST /addblock
    V2->>V3: POST /addblock
    V1->>V1: descarta tx ya incluida
```


``` mermaid
classDiagram

      direction LR

  

      %% ===== Capa Blockchain (bulletin board) =====

      class Blockchain {

        +str node_id

        +str host

        +list~MsgBlock~ blocks

        +list~Transaction~ mempool

        +set~str~ peerstore

        +Fingerprint fingerprint

        +bool lostToAnotherValidator

        +new_transaction(to, msg) Transaction

        +add_peer(peer_host)

        +gossip_peerstore()

        +resolve_split()

        +mine() MsgBlock

        +add_block(block)

        +broadcast_block(block)

        +is_valid_proof(last_block, proof) bool

        +request_mempool()

      }

  

      class MsgBlock {

        +int index

        +str miner

        +str timestamp

        +int proof

        +str prev_hash

        +list~Transaction~ msg

        +hash() str

      }

  

      class Transaction {

        +str to

        +bytes msg

      }

  

      %% ===== Capa Protocolo (Double Ratchet + SBK) =====

      class SBKProtocol {

        -State state

        -str _bootstrap_send_addr

        -str _bootstrap_recv_addr

        -str _recv_addr

        -bool _first_send_done

        -bool _first_recv_done

        +my_send_addr() str

        +watching_addr() str

        +send_message(body) Transaction

        +receive_message(tx) str

      }

  

      class _PlaintextBundle {

        +str next_address

        +str body

      }

  

      class State {

        +X25519PrivateKey DHs

        +bytes DHr

        +bytes RK

        +bytes CKs

        +bytes CKr

        +X25519PrivateKey pending_DHs

        +bytes pending_CKs

        +bytes pending_RK

      }

      class Header {

        +bytes dh

      }

  

      class RatchetAPI {

        <<module>>

        +init_alice(SK, bob_dh_pub) State

        +init_bob(SK, bob_dh_keypair) State

        +encrypt(state, plaintext, ad) tuple

        +decrypt(state, header, ciphertext, ad) bytes

        +pack(header, ciphertext) bytes

        +unpack(blob) tuple

        +peek_next_send_mk(state) bytes

        +peek_next_after_send_mk(state) bytes

      }

  

      %% ===== Capa Anti-Fingerprinting =====

      class Fingerprint {

        <<facade>>

        -Session _session

        -bool _verify

        +DEFAULT_IMPERSONATE : str

        +pad(data) bytes$

        +unpad(padded) bytes$

        +ssl_context() str$

        +post(url, json, timeout)

        +get(url, timeout)

      }

  

      %% ===== Relaciones =====

      Blockchain "1" *-- "0..*" MsgBlock     : blocks

      Blockchain "1" *-- "0..*" Transaction  : mempool

      Blockchain "1" --> "1" Fingerprint     : usa

      MsgBlock    "1" *-- "0..*" Transaction : msg

  

      SBKProtocol "1" --> "1" State          : state

      SBKProtocol ..> Transaction            : crea

      SBKProtocol ..> _PlaintextBundle       : cifra

      SBKProtocol ..> Fingerprint            : pad/unpad

      SBKProtocol ..> RatchetAPI             : encrypt/decrypt

  

      RatchetAPI  ..> State                  : opera sobre

      RatchetAPI  ..> Header                 : produce

  

      Transaction <.. MsgBlock               : agrega
```

- ----

**El protocolo debe cumplir con**:


- Confidencialidad
- Autenticación
- Integridad
- No repudio
- Encriptación

Importante: **Certificados**


Etapa 1

Inicialización del canal de comuniación:

Para la inicialización debo de poder reconocer que estoy hablando con quien quiero hablar. Asumimos lo siguiente:

- Ha habido un intercambio de direcciones identificadoras para el canal de comunicación.
- Ha habido un intercambio de un secreto compartido inicial

Es necesario, para evitar el MiTm tener un secreto inicial cómo bootstraping.

> Puedo hacer uso de CA públicos que luego pierdan el seguimiento en el bulletin board?

**Secreto inicial (recomendado)**
Dado tu escenario (tablón público, Alice y Bob ya intercambiaron direcciones y _posiblemente_ un secreto):

Usa **DH autenticado mediante el secreto inicial**, idealmente con un esquema tipo PAKE. La estructura sería:

- El secreto compartido `s` no se usa directamente como clave, sino para _autenticar_ el intercambio DH (por ejemplo, mezclándolo en la derivación o usándolo en un PAKE para que solo quien conoce `s` pueda completar el handshake correctamente).
- Resultado: obtienes el secreto fuerte `g^(ab)` para la sesión, con _forward secrecy_ (si `s` se filtra después, las sesiones pasadas siguen seguras), y resistente a MITM porque Mallory no conoce `s`.


**CA** certificadora:
El inconveniente real de una entidad certificadora es que se puede enlazar el uso de la aplicación con el usuario. Esto significa que:

1. La entidad certificadora sabe que:
	- Alice intenta certificar $\rightarrow$ Bob
	- Bob intenta certificar $\rightarrow$ Alice
2. Ante un atacante de MiTm activo, podría conocer la identidad del iniciador de la comunicación al usarse un Diffie Hellman inicial efímero no autenticado. (Más detalles con SIGMA, tls 1.3 cifrado de certificados).

### **Etapa 1 - Autenticación y intercambio de llaves**

**Passwortd-Authenticated Key Exachange**

**Vulnerabilidades**
Es susceptible a ataques de fuerza bruta o precomputed attacks. Esto significa que en algún momento se puede recuperar el secreto. - https://eprint.iacr.org/2026/246.pdf

No se ha encontrado ningún protocolo que sea óptimo de cara al PAKE de manera que se implemente y sea lo suficiente seguro y asimetrico (saPAKE).

>To get a secure OT against malicious adversaries, an inefficient solution is embedding a zero-knowledge proof to force the adversary to follow the protocol specification, which is the idea of the GMW compiler [22](https://link.springer.com/chapter/10.1007/978-3-030-77870-5_8#ref-CR22 "Goldreich, O., Micali, S., Wigderson, A.: How to play any mental game. In: Proceedings of the Nineteenth ACM Symposium on Theory of Computing, STOC, pp. 218–229. ACM (1987)")  
>
> - https://link.springer.com/chapter/10.1007/978-3-030-77870-5_8


### **Etapa 1 versión 2 - Autenticación y intercambio de llaves**

1. Ephemeral Diffie Hellman
2. Zero knowledge proof over the `first secret`


### **Etapa 1 versión 3 - Autenticación con el secreto inicial**
Se tiene el secreto inicial, una llave de 256 bits simetrica.

El inicio del protocolo será mediante el uso de la llave simetrica, esto significa que el Diffie Hellman y sus llaves "públicas" se van a enviar de forma privada. 

Se está autenticando que es la persona con la que hablar porque posee un secreto compartido.


Resulta que el modelo de Billboard ya existía antes en un papel citado en 2015. Pero no pasa nada. Lo planteo como un Billboard propio en donde se me ha ocurrido que lo podría hacer es hacer que la prueba de trabajo la haga el usuario que quiere subir la nota y sea en base a los bytes de la nota y tiene que cumplir con un hiper determinado. En función de cuántas notas ha cambiado con el último tiempo, pues será un Bit más alto o más bajo, o podría hacerlo una una medida fija.

-- --

Una seguridad contra un Passive global attack debe ser

- Espacial
- Temporal

(mitjançant el minat de la blockchain). Per al bon funcionament, s'ha de tenir una monitorització constant de la blockchain en temps real (la definició de la blockchain es veurà amb detall a la secció \pendent{número de secció} ) i sempre s'han de sol·licitar tots els blocs, funcionalitat que és intrínseca i deliberada en el funcionament del protocol perquè no es puguin sol·licitar només «certs blocs d'interès», la qual cosa aniria en contra dels interessos de seguretat de l'usuari (concepte que es discutirà més endavant).