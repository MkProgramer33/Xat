
### Citacions suggerides

Punts on té sentit afegir una referència, segons els teus criteris (fet real / cosa que ha passat o podria passar):

**Introducció**

- **«Project PRISM» (Snowden, 2013)** — fet històric real. És el punt més clar de tot el text; cal una citació sòlida (revelacions de The Guardian / Washington Post de juny de 2013).
- **Perfect Forward Secrecy i Break-in Recovery** — propietats criptogràfiques concretes; pots citar l'especificació del Signal Protocol.
- **Vulnerabilitats de Session i Briar davant del traffic analysis** — afirmació tècnica que convé fonamentar amb literatura sobre anàlisi de trànsit.

**Model i objectius (Threat model)**

- **Model del presoner** — concepte acadèmic real (Simmons, _The Prisoners' Problem and the Subliminal Channel_, 1984).
- **Extensió del model a xarxes informàtiques** — és el «més endavant es va estendre»; correspon a Handel & Sandford (1996). Aquí havies perdut la citació original quan vam fusionar el text.
- **Inspecció profunda de paquets (DPI)** com a eina de censura estatal — fet que passa a la realitat.

**Suposicions**

- **Teoria de l'efecte de xarxa (Farrell, Katz, Shapiro, Saloner)** — fet real; cita els articles fundacionals (Katz & Shapiro 1985; Farrell & Saloner 1985).
- **Llei de Metcalfe** — concepte concret atribuïble a Robert Metcalfe.
- **Telegram inviable de prohibir per massa crítica** — esdeveniment real (p. ex. el bloqueig fallit de Telegram a Rússia, 2018–2020). Bona citació periodística/acadèmica.

**Disseny / Implementació**

- **Xarxa Tor** — Dingledine, Mathewson & Syverson, _Tor: The Second-Generation Onion Router_ (2004).
- **Double Ratchet** — Marlinspike & Perrin, _The Double Ratchet Algorithm_.
- **Diffie-Hellman** — Diffie & Hellman (1976).
- **Proof of Work / blockchain / immutabilitat / consens** — Nakamoto (2008). Serveix tant per al disseny com per a les propietats heretades de la blockchain.
- **«La majoria de la comunicació és HTTP»** — ja ho havies marcat tu; necessita un estudi de mesura de trànsit. Ho he deixat senyalitzat al text.



### Estat de l'art i fonamentació teòrica

- **Cita el paper que dona base acadèmica a tota la idea: Choudhuri et al. (2017), _Fairness in an Unfair World_.** És la formalització del _public bulletin board_ (`post`, `getContent`, `getCurrentCounter`) i la finestra de comptador `[T, T+Δt]` que és exactament el teu mecanisme de TTL. Ara mateix parles de «bulletin board» sense cap fonament formal; aquest paper te'l dona i et permet marcar la teva novetat (ells fan _fairness_ entre parts conegudes; tu fas _anonimat_ entre parts desconegudes).
- **Enriqueix la comparació Signal/Telegram/Session/Briar** amb els detalls tècnics que ja tens a `Theses possible progression`: X3DH + Double Ratchet i PFS a Signal; Session usa blockchain (Arbitrum) només com a _registre de validadors_, no per transport, i admet explícitament la resistència al _traffic analysis_ com a _future work_; Briar filtra metadades de capa física via Bluetooth. Això justifica per què la teva idea (blockchain _com a bus de missatges_) és l'angle inexplorat.
- **Afegeix una secció (o subsecció) que defineixi la blockchain.** Al `.tex` hi ha una referència endavant a «la definició de la blockchain es veurà…» que no apunta enlloc. És un buit que es nota.

### Model i objectius / threat model

- **Defineix els quatre nivells d'adversari** que ja tens llistats a `Desarrollo`: _local passive_ (ISP local), _partial passive_ (coalició d'ISP), _Global Passive Adversary_ (model NSA/PRISM) i _active_ (opcional, fora d'abast). El threat model actual barreja tot en un de sol.
- **Afegeix la narrativa de convergència**: el _bulletin board_ fa que tots aquests adversaris convergeixin en capacitat observacional (tots veuen els blocs sencers), de manera que el fingerprinting és l'últim canal lateral que queda. Aquesta frase lliga el threat model amb l'avaluació.

### Disseny (la teva arquitectura real)

- **Substitueix els forats per l'arquitectura que ja tens implementada** (diagrama de classes a `Desarrollo`): capes `Blockchain` / `SBKProtocol` / `RatchetAPI` / `Fingerprint`. Pots fins i tot exportar el `classDiagram` de Mermaid com a figura.
- **Stealth addresses**: el cor del teu disseny és que `tx.to = HMAC(message_key, "addr")` i rota per missatge, donant _unlinkability_ per missatge; el receptor camina en _lockstep_ i precomputa l'adreça següent. Això explica per què cal «sol·licitar tots els blocs» (privacitat de recepció, lligada al problema de **PIR**). Ara mateix el `.tex` ho insinua sense explicar-ho.
- **Documenta el problema de l'adreça de _bootstrap_** (el _chicken-and-egg_ del primer missatge de cada cadena DH, que X3DH resol) i la **rotació diferida del DH** (estat _pending_). Són decisions de disseny no trivials que has resolt.
- **Estructura del bloc**: inclou l'esquema real (`index`, `miner`, `proof`, `prev_hash`, `msg[]`) i, important, que **no hi ha camp `sender`** a la cadena (el diagrama de classes només té `to` + `msg`) — és la propietat de privacitat clau.
- **Fingerprinting**: ja tens fet _padding_ amb **Padmé**, personificació de Chrome i TLS. Explica-ho i justifica Padmé (overhead ~11 % pitjor cas, filtra ~log log n bits) amb la taula que ja tens.

### Implementació

- **Actualitza el _stack_ real**: Python + Flask (no Java/Node, que vas descartar), amb els _endpoints_ (`/addtx`, `/addblock`, `/getmempool`, `/addpeer`) i l'emmagatzematge local en SQLite/JSON sota `~/.tfg-chat/`. Subratlla la idea _bulletin-board_: la cadena només té _ciphertext_ públic; l'estat llegible viu només a la teva màquina.
- **Descriu l'entorn d'estudi amb Docker** (topologia validadors/clients/adversaris en xarxes segmentades, `tc netem`, captura amb `tcpdump`/`pyshark`, variable `ANTI_FP_LEVEL=0..3`). Això és part de la implementació, no només de l'avaluació.

### Avaluació (ara mateix buida; aquí tens tot el contingut)

- **Mètriques quantitatives** (de `Desarrollo`): entropia del conjunt de sospitosos (ideal log₂N), _k-anonymity_ efectiu, _cluster purity_, i _accuracy_ d'un classificador ML (Random Forest) que intenta distingir la teva app d'HTTPS genèric.
- **Atacs concrets a provar**: _statistical disclosure_, _intersection attack_, _flow correlation_ (timing+mida), _application fingerprinting_ i l'_epoch clustering_ (el teu _leak_ propi).
- **Format de resultats**: una taula per mètrica amb/sense defenses × tipus d'adversari (16 escenaris = 4 nivells anti-fp × 4 adversaris). Sense aquestes taules, els resultats són anecdòtics i poc defensables — ho dius tu mateix.

### Treball futur

Tens material per a una secció sòlida: **Header Encryption** (tanca el _leak_ d'època), **criptografia post-quàntica** (CRYSTALS-Kyber/Dilithium, PQXDH; NIST 2024), **MLS (RFC 9420)** per a grups amb cost O(log N), **PIR** per a la privacitat de recepció, la **regla de consens** (migració a PoA + crèdits recíprocs no monetaris), la **cadena podada/efímera** («privacy by seizure») i la **segmentació geogràfica** de `Regla de concenso`.

### Incoherències i limitacions que les notes obliguen a documentar

- **PoW vs. Hashcash/PoA**: la teva implementació real fa **mineria PoW amb «validadors» = minadors** (camp `proof`, `mine()`, `is_valid_proof`), i això coincideix amb el `.tex`. Però les teves notes de disseny proposen **Hashcash (l'emissor paga CPU, sense recompensa ni miner) + PoA**. Has de deixar clar què és l'_ideal_ i què és el _PoC implementat_, i ser coherent. (Això resol el dubte minador/validador que et vaig marcar abans.)
- **El _leak_ d'època (epoch clustering)**: el `header.dh` viatja en clar (primers 32 bytes de `tx.msg`), així que un observador pot agrupar transaccions per època DH. Les _stealth addresses_ donen _unlinkability_ per missatge **però no per època**. Aquesta limitació _contradiu_ l'afirmació «no hi ha diferenciació entre usuaris» si no la matises — cal documentar-la sí o sí.
- **El validador et veu**: HTTPS/Tor no et protegeix del validador, que veu `tx.to` en clar i pot correlacionar la teva IP amb la teva _stealth address_. Matisa-ho a Privacitat.
- **«Instant messaging»**: tens bona munició per defensar el temps de minat (30 s–5 min) com a _batching_ de _mixnet_, donant continuïtat teòrica amb Loopix/Session. Fes-ho explícit en lloc de demanar disculpes per la latència.
- **Nom**: a les notes l'app és «TFG Chat» i el protocol «SBK»; al paper és «AlHabla». Si vols introduir el nom intern del protocol (SBK), defineix-lo; si no, unifica.

### Citacions que pots afegir (ja tens les fonts a la Vault)

Choudhuri et al. 2017 (bulletin board) · paper de Session (arXiv:2002.04609) · Signal docs i Double Ratchet/X3DH · MTProto · Briar · MLS RFC 9420 · NIST PQC · Loopix (mixnets) · l'article de Padmé · _fingerprinting_ JA3.

Si vols, et puc incorporar qualsevol d'aquests blocs directament al `.tex` (per exemple, reescriure l'avaluació amb les taules de mètriques, o afegir la secció de definició de la blockchain i el threat model dels quatre adversaris).




> [!Warning] Direccionamiento
> Se va a hacer el direccionamiento con la pseudo generación de direcciones a partir de una direccion root. Esto es parecido a la utilización de esto para las criptomonedas.



Diffie hellman
1. **Init** Dos persones que volen xerrar diguem, l'Alice i en Bob, han aconseguit intercanviar una Adreça inicial secreta compartida entre els dos usuaris, que és la que es fa servir per identificar els missatges a la blockchain.
2. **Input** L'intercambi de la clau (en el protocol original pública) entre en Bob i l'alice, aquesta mateixa clau es fa servir com a identificador dels seguents missatges.
3. **Input**: La clau privada de lusuari que fa el cicle de diffie hellman
4. **Output**: The DH output que es fa servir com a rootKey per el symettric ratchet que es el mateix DH output que obtindrá en Bob quan Alice li passi la clau publica amb la que ha fet el Diffie hellman ratchet.

Symmetric ratchet

1. **Init**  Root key generat per cada usuario
2. **Input** dh output
3. Output: New Root key que es fa servir per la Recieving/Sending chain que es un conjunt de claus simetricas que es van generan per desencriptar i encriptar els missatges que es volen enviar.

Es fa servir un Diffie Hellman step cada vegada que es passa de enviar a rebre missatges i al revés per alternar entre revieving and sending.

Message encription:

1. **Init** haber preparat el missatge amb el padding i el anti fingerprinting
2. Input, the sending key
3. Encriptem el missatge i també la seguent direcció a la que s'haurá de buscar el nou missatge (de manera que Alice li envia un missatge a en bob, i en aquest missatge li envía a quina direcció Alice buscará el missatge a rebre, Alilce li pot enviar varis missatges a en bob i aquesta adreça no canviara però desde el punt de vista dún atacant com s'encripta amb diferents claus no es pot deduir quina adreça és).

Message decription:

1. **INIT** haber recuperat un missatge del block on la direcció és la que savia acordat.
2. Input, the encripted message
3. Desencriptem el missatge i en cas d'un pas de diffie hellman ratchet, també recuperem en aquest mateix missatge la nova clau que es fa servir per el ratchet step (la clau que és pública en el algorisme orignal no es pública en aquest cas, no per cap raó en concret). 

Entire process

1. **Init**  Saconsegueix intercamviar les adresses inicials amb les que els usuarios Bob i Alice senvien missatges.
2. Alice, que ha fet el Diffie hellman i ja te la sending chain, encripta un missatge per a en bob cap a la adreça que en bob buscará en la blockchain i li envía la nova direcció on estará buscant el missatge que en bob li envii.
3. En bob reb el missatge i el decripta
4. En bob li respon enviantli un nou missatge i la nova direcció on buscara el missatge a rebre



Pujada de la transacció
1. Input: La direcció a la que senvía
2. El missatge encriptat que se envía
3. Es genera la transacció com [to:direcció, msg=(encripted text)]
4. Es puja a la mempool per a ser minat
5. Els miners agafan un conjunt de transaccións i generan unhash que ha de validar que sigui un hash mes petit que x i ha de estar compost amb la informacio2 de lanterior block.


Rebuda de la transacció
1. l'usuari busca a la blockchain la transacció amb la direcció desitjada
2. s'aconsegueix el missatge encriptat
3. s'aconsegueix la nova direcció o ''next adress''

Fingerprinting - Preparació del missatge

1. Input: missatge a enviar
2. Output: Estandarització de la mida del missatge

Fingerprinting - Impersonate
Es fa servir una ipersonalització del chrome en la implementació donada, però podría ser cualsevol altre buscador com safari, firefox...



> [!warning] Tener claro que se envia donde esta el siguiente mensaje que envio en la blockchain para facilitar la recuperacion de este.
> 