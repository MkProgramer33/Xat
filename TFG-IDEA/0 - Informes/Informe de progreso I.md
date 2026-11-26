## 1. Revisió d'objectius _(Objectius — 10 %)_

### 1.1 Objectius originals i estat actual

| #   | Objectiu original                               | Estat | Observació                                                                                                                                       |
| --- | ----------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| O1  | Definición de la arquitectura descentralizada   | Done  | Se ha necesitado más tiempo del esperado, lo que ha cambiado el tiempo dedicado a este objetivo                                                  |
| O2  | Diseño funcional de la aplicación               | Done  | Se hace un diseño simple pero de interés práctico                                                                                                |
| O3  | Diseño del sistema de aleatorización de tráfico | Done  | Se propone una arquitectura de capas que permitirá ofrecer un sistema robusto contra el análisis de tráfico tanto para BlockChain cómo para P2P. |
| O4  | Diseño del sistema criptográfico                | Done  | Se ha estudiado y escogido cuál tecnología se va a usar (Signal) y cómo.                                                                         |

### 1.2 Nous objectius identificats durant el desenvolupament

Se identifica la elección concreta del sistema critográfico, no especificado en el informe inicial pero sí mencionado. Dado que se desea hacer uso del protocolo Signal.

---

## 2. Seguiment de la planificació _(Planificació — 10 %)_

### 2.1 Resum d'activitats del període

| Tasca                                    | Estat planificat | Estat real  | Desviació | Causa i acció correctora                                                                                                                                                                                            |
| ---------------------------------------- | ---------------- | ----------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Diseño de la interfaz de la Aplicación   | 3/3 - 5/3        | 3/3 - 5/3   | 0 días    | Se ha llevado a cabo cómo se planificó.                                                                                                                                                                             |
| Diseño de arquitectura general           | 3/3 - 13/3       | 24/3 - 10/4 | + 10 días | Se ha necesitado de tiempo de más. Además de que no se ha optimizado el tiempo que se tenía.<br>Se debe mover el resto de tareas y reducir su tiempo para no perder mucho tiempo en la siguiente etapa (Desarrollo) |
| Diseño del sistema criptográfico         | 13/3 - 25/3      | 12/4 - 21/4 | 10 días   | Se ha requerido de tiempo de más.<br>                                                                                                                                                                               |
| Diseño del sistema anti-traffic analysis | 25/3 - 8/4       | 12/4 - 21/4 | 10 días   | Se ha requerido de tiempo de más.                                                                                                                                                                                   |
| Preparación del informe de Progreso I    | 8/4 - 12/4       | 10/4 - 22/4 | 10 días   | Se ha visto afectado por el tiempo de hacer el diseño de la arquitectura.                                                                                                                                           |
|                                          |                  |             |           |                                                                                                                                                                                                                     |

### 2.2 Cronograma actualitzat

Se puede ver cómo la etapa de desarrollo del sistema se verá afectada por el sobretiempo del diseño de la arquitectura.

![[Screenshot 2026-04-12 at 18.55.33.png]]

## 3. Metodologia aplicada _(Metodologia — 10 %)_

> **Qué evalúa el rubric:** "Aplica els mètodes o procediments de treball de manera molt competent per al desenvolupament del seu propi treball. Justifica convenientment qualsevol canvi introduït."

### 3.1 Metodologia de disseny arquitectònic

Explica cómo has abordado la decisión de arquitectura. Por ejemplo:

- **Revisió sistemàtica de la literatura:** He analitzat [N] articles/papers sobre arquitectures E2EE existents, classificant-los per topologia (clàssica, P2P, Blockchain).
- **Anàlisi comparativa multicriteri:** He definit un conjunt de criteris d'avaluació (seguretat, escalabilitat, latència, complexitat d'implementació) i he comparat les arquitectures candidats.
- **Prototipatge exploratiu:** [Si ya has implementado algo, aunque sea mínimo, menciónalo aquí]

### 3.2 Justificació de canvis metodològics respecte al pla inicial

Si has cambiado algo de cómo planificabas trabajar (p. ej. habías pensado hacer un prototipo antes de la comparativa, pero finalmente hiciste al revés), justifícalo aquí.

---

## 4. Desenvolupament _(50 % d'aquest informe — la secció més important)_

> **Qué evalúa el rubric:** "Ha executat correctament i en la seva totalitat la planificació prevista [...]. Les tasques són d'una dificultat similar a la que s'exigiria a un enginyer informàtic en un projecte real."
> 
> Esta sección es la mitad de tu nota. Debe mostrar trabajo técnico real: decisiones de diseño, diagramas, comparativas fundamentadas, y una arquitectura concreta elegida y justificada. No vale solo describir qué has leído — debes mostrar qué has **decidido** y **por qué**.

---

#### 5.0 Diseño visual de la aplicación
Por interés de simplificación y de visualización se ha optado por hacer una interficie gráfica de terminal ofreciendo un estilo clasico y fácil de utilizar que cumpla con los mínimos objetivos planteados. 

![[Screenshot 2026-04-20 at 13.28.44.png]]

### 5.1 Anàlisi de les arquitectures candidates

#### 5.1.2 Arquitectura P2P (Peer-to-Peer E2EE)

**Descripció:** 



**Diagrama:**



**Avantatges:**

- Cap servidor té accés als metadades dels missatges
- Millora significativa de la privadesa enfront de traffic analysis passiu
- Descentralitzat i resilient

**Desavantatges:**

- NAT traversal complex (WebRTC STUN/TURN)
- Dificultat per a missatges offline (el receptor ha d'estar en línia)
- Escalabilitat limitada per a grups grans

**Papers de referència principals:** [cita IEEE del paper P2P E2EE de Practical Approach...]

---

#### 5.1.3 Arquitectura basada en Blockchain

Las opciones estudiadas de una arquitectura basada en blockchain són:
- El uso de la BlockChain cómo sistema de PKI distribuida: Haciendo que el sistema de certificación y compartición de la llave pública esté expuesta en los bloques de la cadena para no depender de una entidad centralizada certificadora. Usando el método de intercambio de mensajes clásico centralizado.

- Cómo almacén de mensajes: La blockChain almacena tanto los datos de contacto cómo los mensajes en sí. Para solucionar el inconveniente del uso de PoW o el uso de BlockChains ya existentes que representarían un coste monetario se plantea el uso de BlockChains privadas para diferentes grupos o personas. 


### 5.2 Anàlisi comparativa multicriteri

|Criteri|Pes|Clàssica (Signal+WS)|P2P|Blockchain|
|---|---|---|---|---|
|Seguretat del contingut (E2EE)|25%|✅ Alt|✅ Alt|✅ Alt|
|Privadesa de metadades (anti-traffic analysis)|20%|❌ Baix|✅ Alt|✅ Mig|
|Latència / UX temps real|20%|✅ Baix|🔶 Mig|❌ Alt|
|Complexitat d'implementació (scope TFG)|20%|✅ Assolible|🔶 Mig|❌ Molt alta|
|Disponibilitat (missatges offline)|15%|✅ Sí|❌ Difícil|🔶 Complex|

---

### 5.3 Arquitectura seleccionada i justificació


---

### 5.4 Disseny detallat de l'arquitectura seleccionada

#### 5.4.1 Components principals del sistema


## 5. Fonts d'informació i bibliografia _(Fonts — 10 %)_

> **Qué evalúa el rubric:** "Presta notable atenció a la diversitat tipològica de fonts (monografies, articles, tesis, informes), no limitant-se a un sol àmbit documental. Proporciona a l'informe les referències bibliogràfiques completes, en l'estil aconsellat."
> 
> ⚠️ La tutora ya señaló esto en el informe inicial. **Usa formato IEEE** (el estilo oficial del grado) y asegúrate de que cada referencia sea completa: autores, título, revista/conferencia, año, DOI/URL.

### 4.1 Classificació de fonts consultades

|Categoria|Fonts|
|---|---|
|Articles de recerca (peer-reviewed)|[N] articles (Signal protocol, Diffie-Hellman, etc.)|
|Documentació tècnica oficial|[Signal Protocol spec, WebSocket RFC, etc.]|
|Treballs acadèmics (TFG/TFM/tesi)|[si has consultado alguno]|
|Blogs tècnics i implementacions de referència|[qed42.com, quarkslab, etc.]|
|**Total**|**[N] fonts**|

### 4.2 Fonts clau per a aquesta fase

> Lista aquí las fuentes más relevantes para el diseño de arquitectura, con una frase de por qué cada una es relevante. Esto demuestra que has hecho una lectura crítica, no solo un listado.

**[1] Cognome, N. (any). "Títol del paper." _Nom de la revista/conferència_, vol. X, pp. Y–Z. DOI: ...** → _Rellevància: descriu la implementació de referència del protocol Signal amb WebSockets, que és la base de l'arquitectura clàssica avaluada._

**[2] Cognome, N. et al. (any). "Títol." ...** → _Rellevància: ..._

> Continúa con el resto. Usa IEEE: apellidos, inicial nombre, año, "título entre comillas", _revista en cursiva_, vol., nº, pp., DOI.


## 7. Conclusions provisionals i properes etapes

> Aunque este criterio no puntúa en el Progrés 1, incluirlo demuestra madurez técnica y ayuda a la tutora a ver que tienes visión del proyecto completo.

### 7.1 Conclusions de la fase de disseny arquitectònic

- S'ha analitzat el trade-off entre privadesa de metadades (P2P / Blockchain) i viabilitat d'implementació, concloent que [tu conclusión]
- L'arquitectura [seleccionada] ofereix [principales ventajas] tot i que presenta [limitaciones que abordarás]
- El protocol Signal (X3DH + Double Ratchet) és la solució més madura i documentada per al xifratge E2EE en sistemes de missatgeria

### 7.2 Properes etapes

|Tasca|Termini estimat|
|---|---|
|Finalitzar el disseny del sistema criptogràfic (subtasca 2 ClickUp)|[data]|
|Dissenyar el sistema anti-traffic analysis (subtasca 3 ClickUp)|[data]|
|Implementar el prototip funcional complet|[data]|
|Progrés 2|[data]|



