# DNS en LLARP

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

LLARP utiliza DNS como su interfaz principal para resolver, mapear y consultar recursos dentro de la red LLARP.
Esto no se hizo porque DNS sea un *buen* protocolo, sino porque casi todas las aplicaciones relevantes de espacio de usuario saben hablar DNS en todas las plataformas.
Usar DNS en LLARP permite una configuración mínima con el conjunto actual de protocolos estándar.

LLARP proporciona 2 TLD internos: `.loki` y `.snode`.

En Linux, el daemon vincula DNS a `127.3.2.1:53` por defecto. Las compilaciones con soporte para systemd también vinculan `127.0.0.1:0`. En otras plataformas el valor por defecto es `127.0.0.1:53`. Puedes cambiar esto con `[dns] bind=`.

## .snode

El TLD `.snode` direcciona a un router LLARP como `<clave pública de identidad ed25519 codificada en zbase32>.snode`.
El tráfico dirigido a un nombre `.snode` tiene un origen autenticable solo si proviene de otro router LLARP válido.
Los clientes también pueden enviar tráfico hacia y desde direcciones mapeadas a nombres `.snode`, pero la dirección de origen en el lado del relay es efímera.
En ambos casos, el router LLARP reescribe la IP de destino del tráfico IP dirigido a direcciones mapeadas a nombres `.snode` a la IP de su interfaz local. Esto mantiene el tráfico en la interfaz del router e impide usar `.snode` como exit.

`random.snode` responde con un CNAME hacia un relay conocido actualmente.

## .loki

El TLD `.loki` direcciona rutas publicadas de forma anónima hacia clientes LLARP en la red.

`localhost.loki` hace referencia al cliente local.

Cuando hay un mapeo de salida activo, el DNS del cliente también responde a `exit.localhost.loki`. Una consulta `A` devuelve un CNAME hacia la dirección `.loki` del exit mapeado y la dirección TUN local. Una consulta `CNAME` devuelve la dirección del exit mapeado. Una consulta `TXT` devuelve el mapa de salidas actual como entradas `range=address;`. Si no hay ningún exit mapeado, esas consultas devuelven NXDOMAIN. Las consultas `AAAA` en el TUN del cliente siguen el comportamiento IPv6 descrito abajo.

Los nombres cortos como `example.loki` se analizan sintácticamente, pero el manejador DHT `FindName` actual devuelve un mapeo vacío. Prefiere la dirección `.loki` completa en zbase32.

## ¿Qué registros se proporcionan?

Los nombres `.loki` y `.snode` pueden sintetizar:

* Registros `A` para el mapeo de direcciones
* Las consultas `AAAA` están implementadas; el endpoint TUN del cliente actualmente deja desactivado el mapeo IPv6, mientras que un endpoint de salida activa IPv6 cuando su rango configurado es IPv6
* Registros `MX` que apuntan al nombre consultado
* Registros `CNAME` para nombres auxiliares como `random.snode`, `localhost.loki` y `exit.localhost.loki`
* Consultas `PTR` para resoluciones inversas de direcciones mapeadas
* Registros `TXT` para datos de contacto de relays, mapas de salida en `exit.localhost.loki` y `netid.localhost.loki`

Los subdominios de una dirección `.loki` completa se mapean a la misma dirección de cliente, por lo que `www.<zbase32>.loki` resuelve igual que `<zbase32>.loki`.

Tanto `.loki` como `.snode` pueden proporcionar opcionalmente registros `SRV` a partir de entradas `[network] srv=`.
