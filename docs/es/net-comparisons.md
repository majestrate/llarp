# ¿En qué se diferencia LLARP de ...?

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

## Tor Browser

Tor Browser es un navegador web Firefox endurecido pensado exclusivamente para navegar sitios http(s) a través de Tor. Está diseñado como un navegador completo y autocontenido que abres y ejecutas para navegar por la Web (no todo internet) de forma anónima.
LLARP no proporciona un navegador web en este momento porque no es en absoluto una tarea pequeña, y menos aún hacerlo de forma segura, robusta y privada. Las contribuciones de la comunidad son bienvenidas.

## Tor / Servicios Onion

Aunque Tor Browser es el principal producto orientado al usuario del Proyecto Tor, el verdadero motor es Tor en sí. Tor ofrece una manera de anonimizar conexiones TCP iniciadas por un cliente y, opcionalmente, también al destinatario cuando se usa una dirección `.onion`. LLARP ofrece un conjunto de funciones similar, pero puede transportar cualquier cosa que pueda encapsularse en un paquete IP (actualmente solo tráfico unicast).

La experiencia de usuario de LLARP difiere enormemente de la de Tor. Por defecto no proporcionamos conectividad de salida. Dado que el modelo de amenazas de cada usuario varía mucho en alcance y profundidad, no existe una solución única que sirva para todo en cuanto a nodos de salida. Por el momento los usuarios obtienen la información de su nodo de salida fuera de banda. En el futuro queremos añadir un descubrimiento descentralizado de servicios en toda la red, no limitado solo a proveedores de salida, pero actualmente no está implementado. Creemos que al no imponer restricciones centralizadas sobre los requisitos de los nodos de salida puede existir un conjunto mucho más diverso de salidas. Además de salidas completamente abiertas y sin restricciones, también tiene valor permitir proveedores de salida «especializados» que puedan aplicar filtrado estricto o bloqueo geográfico para cumplir con requisitos normativos o de cumplimiento.

LLARP además fomenta la selección manual y fijación de conexiones de borde para adaptarse al modelo de amenazas de cada usuario.

## I2P

Integrar aplicaciones para que utilicen la capa de red de I2P es complicado y frena gravemente su adopción masiva.
LLARP adopta el enfoque inverso a I2P: integrar aplicaciones en LLARP no debería requerir adaptadores personalizados ni modificaciones de código para que funcionen.

## DVPN / Proxies VPN comerciales

Las VPN de un solo salto pueden ver tu IP real y todo el tráfico que tunelizas a través de ellas. Pueden entregar tus datos a las autoridades incluso si afirman no guardar registros.

En LLARP solo se puede ver 1 de estas 2 cosas, pero NUNCA ambas:

* Datos cifrados que provienen de tu IP real hacia el primer salto de un router LLARP y se reenvían a otro router LLARP.
* Un exit de LLARP ve tráfico procedente de una dirección `.loki`, pero no tiene idea de cuál es la IP real detrás de ella.

Los túneles VPN comerciales de un solo salto no guardan registros por **política**. Simplemente tienes que confiar en que dicen la verdad.

LLARP no guarda registros por **diseño**: no tiene elección al respecto porque la propia tecnología dificulta enormemente hacerlo.

Cualquier cliente LLARP puede actuar como exit si lo desea y no requiere stakes de nodo de servicio. Las herramientas de pago y orquestación de salidas no están implementadas; los clientes eligen sus salidas fuera de banda.
