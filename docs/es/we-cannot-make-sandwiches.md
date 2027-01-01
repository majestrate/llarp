# Lo que LLARP no puede hacer

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

LLARP hace muy bien unas cuantas cosas, pero obviamente no puede hacerlo todo.

## Anonimizar huellas del sistema operativo / aplicaciones

Mitigar el fingerprinting del sistema operativo y de las aplicaciones es responsabilidad del sistema operativo y de las aplicaciones. LLARP es un router onion de paquetes IP insuplantable; ajustar las huellas del sistema operativo para que sean uniformes sería excelente incluso fuera del contexto de LLARP. Crear un paquete de sistema operativo así es una gran idea, pero queda fuera del alcance de LLARP. Invitamos a otros a desarrollar una solución para ello.

## Malware

LLARP no puede impedir la ejecución de programas maliciosos. Lamentablemente, la seguridad informática no puede resolverse unilateralmente mediante software de red sin simplemente descartar todo el tráfico entrante y saliente.

## Telemetría / envío de datos a terceros

LLARP no puede impedir que software instalado envíe datos de uso arbitrarios o información privada a Microsoft/Apple/Google/Amazon/Facebook/etc. Si utilizas un servicio que requiere comunicarse con sus servidores para funcionar, ese es el precio que pagas por usarlo.

## Hacer sándwiches

En esencia, LLARP es tecnología que anonimiza y autentica tráfico IP. Por ahora LLARP no puede hacerte un sándwich. No, ni siquiera como root.
