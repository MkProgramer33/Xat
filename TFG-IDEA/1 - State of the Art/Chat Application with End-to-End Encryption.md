--- --

Comenzar con el estado del arte (Telegram, Signal).
Con detalle los diseños, que cambiara o que problema no solucionan. 

**Dummy traffic.**
**P2p. --> Optimización de memoria** Redundancia
Principales problemas de las aplicaciones p2p

Consejo: Comparar 3 aplicaciones distintas.

[[Pasos a seguir de cara al TFG]]
# State of the art
Main question: ¿Cómo puedo asegurarme que no existe una back door? Hazlo tú mismo.
Puedo crear una herramienta que te de los bloques necesarios para construir tú sistema, haciendo que cualquiera pueda montarlo y ninguno lo tenga en realidad. ¿Cómo afrontarías la compatibilidad entre dispositivos y sistemas? Los bloques tienen que poder hablar con todos de forma segura dando igual quien lo monte.
¿Si todo el mundo monta el sistema ningún gobierno puede obligarte a montar una back door o sí?

[E2EE explained](https://www.brside.com/academy/is-your-chat-safe-end-to-end-encryption-explained)
[Team Wire: E2EE secure or deceptive?](https://teamwire.eu/en/blog/end-to-end-encryption/)

**BlockChain Based**
- Briar [^2] 
- Session [^3] 
![[2002.04609v3 1.pdf]]

**Conclusiones del Paper de Session**
Es un sistema que no utiliza BlockChain cómo core de intercambio de mensajes sinó cómo método de validación de nodos centrales, haciendo que la acción maliciosa sea muy cara.
Es muy interesante pero la idea que se me ocurrió a mí es distinta.

**Conclusiones Briar**
Muy interesante la opcionalidad de Bluetooth y conexión Wifi la verdad, pero muy poco segura. No necesitas metadatos ahí, puedes ver fácilmente quien le está hablando a quien y para eso solo acercate y dile hola.


-- --
> [!note] Idea principal
> Usar la tecnología BlockChain para usar en el core del intercambio de mensajes. De tal manera que no se almacenan intercambios monetarios sinó mensajes cifrados que cualquier persona puede subir y cualquier persona puede leer. 
> Haciendo así muy difícil de rastrear la mensajería.
> 
-- --

**Local Bluetooth network**
[BitChat](https://bitchat.free)

![[Instant_messengers_protocols.svg]]
*Protocolos de instant messagin existentes* [^4]

-- --
Punto de vista legal sobre un sistema perfecto.

> La idea de que los mensajes podrían tener una limitación de seguridad de 100 años. De manera que se puede transcurrido ese tiempo se pueda leer en plano todos estos datos. ¿A la gente le importaría? Sí, ya no querrían usar el sistema.
> ¿Pero de esta manera ya no podría usarse para el mal? Que va

-- --

BlockChain cómo centralización --> Bootstrap inicial.
BlockChain propia --> ¿Incentivos?
BlockChain ya existente --> ¿Que incentivos tiene el pagar?

-- --

### Los dos grandes

- Telegram [^5] y su protocolo MTProto[^6]
- Signal [^7]

Signal al ser Opensource y su librería tan buena, podría usarla para montar algo.


## [[1a sessió de seguiment - Lliurament informe inicial]]

# Bibliografía

[^1]: _Signal Protocol_. (2025, diciembre 22). Wikipedia.org. https://en.wikipedia.org/wiki/Signal_Protocol

[^2]: https://en.wikipedia.org/wiki/Briar_(software) https://medium.com/@DarKrMsg/briar-advantages-cons-dangers-34b773fb7244

[^3]: https://arxiv.org/pdf/2002.04609

[^4]: https://en.wikipedia.org/wiki/Instant_messaging

[^5]: https://es.wikipedia.org/wiki/Telegram

[^7]: https://signal.org/docs/

[^6]: https://es.wikipedia.org/wiki/MTProto

---

## See Also
[[TFG possible progression]]

[^8]: Choudhuri, A. R., Green, M., Jain, A., Kaptchuk, G., & Miers, I. (2017). *Fairness in an Unfair World: Fair Multiparty Computation from Public Bulletin Boards*. Johns Hopkins University. https://eprint.iacr.org/2017/1091.pdf
