-- --


- [[Informe de progreso I]]

######  [WebSockets + Signal implementation](https://www.qed42.com/insights/developing-a-real-time-secure-chat-application-like-whatsapp-signal-with-end-to-end-encryption)

###### [Recent E2E Encrypt approaches](https://arxiv.org/html/2509.10313v1)
###### [Secure Messagin and Group Protocols](https://blog.quarkslab.com/secure-messaging-apps-and-group-protocols-part-1.html)


# Diseño

Cómo se ha planteado antes, uno de los criterios que debe cumplir esta aplicación es que sea descentralizada ofreciendo una capa extra de seguridad a la hora de intercambiar ensajes.

Con la presencia de esta idea se encuentra la posibilidad de usar la tecnología BlockChain que añade tres conceptos que una red P2P no ofrece de base:
- Una estructura de datos que es resistente al "tampering" haciendo que en caso de que se quiera modificar los datos sea detectado.
- Un mecanismo de concenso en dónde los nodos siguen unas reglas para participar
- Todos los nodos mantienen una replica de la cadena haciendo con la meta de que todos acceden para tener la misma información pero no se puede determinar que de la blockChain les pertence 
- (que mensajes son para el si es que los hay).

Por eso a lo largo del trabajo se ha analizado la posibilidad de implementar una BlockChain para ofrecer estas ventajas en la aplicación.

> [!warning] Principal inconveniente

Las reglas de concenso son cruciales para hacer la blockChain y por tanto, la red, resistente a diversos ataques como por ejemplo DDoS.
Estas reglas de concenso se mencionarán más adelante.

-- --

### Justificación
Arquitectura blockChain

La arquitectura blockchain se ha escogido porque proporciona simultáneamente tres propiedades que ninguna otra tecnología ofrece combinadas: un orden global consensuado de los mensajes sin necesidad de un coordinador central, una historia inmutable y verificable por cualquier participante, y un modelo permissionless en el que nadie puede ser coaccionado para actuar como puerta trasera del sistema. Sobre esta base, el modelo de bulletin board público  encaja de forma natural: los mensajes se publican cifrados y nadie, ni siquiera los validadores, puede determinar quién es el remitente ni a quién va dirigido cada contenido. Es importante destacar que una blockchain no es una tecnología monolítica sino una aplicación construida sobre una red P2P subyacente,  lo que significa que la capa de consenso y el libro mayor son la estructura de datos añadida sobre ese transporte P2P para garantizar ordenación y resistencia al tampering. Si se prescindiera de esa estructura de datos y se utilizase únicamente la red P2P, se obtendría un sistema funcional de mensajería E2EE — similar al propuesto por el paper _Practical Approach to Design and Implement a P2P and E2EE Instant Messaging System_ sobre IPFS — pero se perderían precisamente las propiedades que justifican la elección: el orden global, la verificabilidad por terceros y la imposibilidad de reescribir la historia por parte de nodos maliciosos. Por tanto, la blockchain no se emplea por moda ni por almacenar datos, sino como la mínima capa adicional necesaria sobre P2P para convertir un canal de transporte anónimo en un bulletin board público, resistente a la censura y auditablemente honesto.

Se busca también crear un Pove of Concept que exprese las posibilidades de este sistema incluso si no se ha podido implementar un sistema de incentivo completamente compatible con un sistema descentralizado (que es el problema principal de esta idea).

Además de que es una tecnología menos estudiada y dispone de muchos aspectos posibles que mejorar:
- La complejidad de implementación y distribución
- La latencia del sistema y la aplciación
- Objetivo de crear un PoC



| Problem                       | Detail                                                                                                                                                                                             |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Cost**                      | Ethereum gas fees can be $0.01–$10/message. Requires cheap L2 (Arbitrum, Polygon) or a dedicated chain                                                                                             |
| **Latency**                   | Ethereum: ~12s per block. Even Solana (~400ms) is slower than centralized alternatives                                                                                                             |
| **On-chain metadata**         | Even with encrypted content, the blockchain records: sender address, timestamp, message size, posting frequency — massive metadata leak                                                            |
| **Recipient polling privacy** | Bob polling the chain leaks *which* address he cares about. Requires **Private Information Retrieval (PIR)** — a cryptographic primitive for retrieving items without the server knowing which one |
| **Spam**                      | Permissionless posting = spam vector. Needs client-side proof-of-work or rate limiting                                                                                                             |


-- --

### Thread Model
Define your adversary explicitly: is it a single compromised validator, a Global Passive Adversary watching the whole network, a subpoena against one user's device, or all of these? For each adversary class, state what must remain secret



### Bulletin-board model

En el caso de las reglas de consenso de la blockChain nos encontramos con tres propuestas:

**Prueva de autoridad**
En dónde se confíe en un pequeño grupo de nodos que sean validadores y honestos. El problema es el confiar en la honestidad de este grupo de nodos que va en contra de un sistema descentralizado.

**Prueba de trabajo**
Un sistema en donde se tenga que hacer HashCat y un PoW que va variando en caso de que se detecte un sobreuso de la red. El problema es que no es infalible contra ataques DDoS.

**Sistema de tokens**
Un sistema de monetización de los mensajes mediante tokens, el problema es limitar a los usuarios los mensajes que se pueden enviar y que otros usuarios solo se dediquen a farmear tokens.



# La arquitectura
La arquitectura se define cómo un conjunto de capas que se encargan cada una de resolver un paso del proceso cómo se puede entender del OSI network model. 

Para una aplicación de mensajería E2EE las capas serían:

- Application: Esta capa es la última capa de la aplicación ofreciendo los mensajes y la información a la parte que el usuario ve. Por tanto es la que se encarga del funcionamiento de la UI y de el manejo del input del usuario.
	- Session: Esta capa se encarga del manejo de la apertura y el cierre de las sesiones entre ususarios y procesos.
	- Cryptographic: Encargada de los protocolos criptograficos que ofrecen la seguridad.
	- Dirección y privacidad: Encargada de ofrecer la dirección del usuario que es necesaria para ver los mensajes.
- Trafico: Capa que se encargará de recuperar y enviar los mensajes ofreciendo un sistema robusto a **traffic-analysis**.
- Red: Tor network para ofrecer anonimato y privacidad.

### Applicación

La aplicación será una aplicación de terminal simple que ofrecerá inicialmente los servicios básicos que se puede imaginar uno de un sistema chat E2EE:
- Un mecanismo de grupos
- Un mecanismo de mensajes usuario a usuario
- Información personal, login y logout

La terminal se comunicará mediante una API usando HTTP a la capa correspondiente.

```mermaid
sequenceDiagram
	participant Frontend
    participant Backend
    participant Blockchain
    
    Frontend->>Backend: Get messages - HTTP
    Backend->>Blockchain: Polls for new messages (via Tor)
    Blockchain->>Backend: Fetches from chain
    Backend->>Backend: Decrypts only his messages
    Backend->>Frontend: Post message - HTTP 
```

### App: Sessión; https://signal.org/docs/specifications/doubleratchet/
Capa encargada de establecer la sesión y las llaves entre los usuarios. Hace uso del protocolo Signal.

Para establecer la sesión se hace uso del algoritmo Double Ratchet algorithm que cómo se menciona en la documentación oficial es usado por dos partes para el intercambio de una secret key. Normalmente se usaría un protocolo para usar solaemtne una llave en toda la sesión pero en el caso de Double Ratchet se genera una nueva llave cada Double ratchet message haciendo que no comprometa mensajes pasados y futuros.

Utiliza las denominadas cadenas KDF que son compuestas por la KDF key, un input y generan la nueva llave criptografica.

![[Screenshot 2026-04-20 at 17.31.44.png|500]]

En una sesión Double Ratchet cada usuario almacena 3 KDF chains diferentes:
- Root chain
- Sending chain
- Recieving chain

Además los dos usuarios tienen lo que se llama un Diffie-Hellman ratchet en dónde intercambian llaves publicas y el output de la función es el input de la **root chain**.

El output de la **root chain** es el input inicial de las cadenas de enviar y recibir que son lo que se dice **symmetric-key ratchet** y tienen un input constante pero generan llaves únicas para cada mensaje.

![[Screenshot 2026-04-20 at 17.51.58.png|500]]

Por cada mensaje envíado se hace un nuevo paso del DH ratchet y uniendo estos entendemos lo que se conoce cómo **Double Ratchet** que combina ambos para evitar el comproimiso de todos los mensajes (en el caso de robo de llaves se podrá des encriptar solamente un subconjunto muy pequeño).

![[Screenshot 2026-04-20 at 17.59.18.png|500]]
Descripción: If Alice next receives a response _B1_ from Bob, it will contain a new ratchet public key (Bob’s public keys are labelled with the message when they were first received). Alice applies a DH ratchet step to derive new receiving and sending chain keys. Then she applies a symmetric-key ratchet step to the receiving chain to get the message key for the received message.


### App: Dirección

Para la inicialización de la sesión se genera una llave pública específica para el nuevo contacto que será lo que deba buscar el otro usuario por primera vez. A partir de entonces junto al mensaje se enviará cuál es la siguiente dirección con la que se enviará el siguiente mensaje que corresponde a: 


### App: Traffic
Esta capa se encargará de ofrecer resistencia al analisis de tráfico mediante:
- Padding: Todos los mensajes tienen el mismo tamaño (por pertenecer a la blockchain)
- Batching: Cómo la blockchain publica los bloques siempre cada mismo intervalo no se puede analizar entre quien y quien se está hablando ya que todos recuperan los bloques de la misma manera al mismo tiempo.
- Ranzomización: Para evitar que se adivine que se está usando la aplicación también se aleatoriza un poco la manera en la que se comunica el backend con la blockchain.

El inconveniente intrínseco de la ranzomización de mensajes en caso de inactividad es el ancho de banda.

### App: Network
Esta es la más simple de todas ya que se usará TOR para ofrecer una capa de anonimato.
Isolating sensitive endpoints, as you already mentioned, means ensuring that the sender-identity and receiver-identity circuits are never the same network connection. Concretely: run two Tor circuits per client, use one exclusively for posting and one exclusively for polling, and rotate them periodically. If you ever mix them, a compromised Tor relay could correlate "this IP posts" with "this IP reads" and join them into a single tracked identity.

### Storage
En el caso del almacenamiento de los mensajes será una ventana de bloques que se va a ir moviendo con respecto a los mensajes que se suben a la Blockchain y el historial completo deberá ser local. Haciendo imposible un sistema de recuperación de chats en caso de perdida.

![[decentralized_e2ee_chat_layered_architecture.svg|5000]]


## P2P architecture

###### Paper for P2P E2EE implementation 
![[Practical_Approach_to_Design_and_Implement_a_P2P_and_E2EE_Instant_Messaging_System.pdf]]

###### BlockChain Based
![[Blockchain-enabled_End-to-End_Encryption_for_Instant_Messaging_Applications.pdf]]

![[KeyChain_Blockchain-Based_Key_Distribution.pdf]]![[Secure_Private_Blockchain-Based_Instant_Messaging_Platform_for_Social_Media_Services.pdf]]


