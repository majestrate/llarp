# Configurar un exit

> *Nota: Esta documentación fue traducida automáticamente con Google Gemini Neon Extra.*

Un exit es un cliente. Genera una configuración de cliente con `llarpd -g` y ejecuta `llarpd` sin `-r`. Opciones como `exit`, `keyfile`, `reachable`, `paths` y `exit-node` son exclusivas de cliente; una configuración de relay las ignora.

Para configurar LLARP como exit, agrega algo similar a esto en `llarpd.ini`:

    [router]
    min-connections=8
    max-connections=16

    [network]
    exit=true
    keyfile=/var/lib/llarpd/exit.private
    reachable=1
    ifaddr=10.0.0.1/16
    hops=2
    paths=8

`hops` debe estar entre 1 y 8. El valor por defecto es 4. `paths` debe estar entre 3 y 8. El valor por defecto es 6. `reachable` es `true` por defecto.

Después de cargar la configuración, `llarpd` cambia al directorio de datos, por lo que un `keyfile` relativo se resuelve desde ese directorio. Una ruta absoluta se usa tal cual. El directorio de datos en sí ya debe existir.

Una vez que el daemon esté en ejecución, habilita el reenvío IP y NAT como root. Reemplaza `eth0` por la interfaz utilizada para salir a internet y haz coincidir el prefijo de `ifaddr`:

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

Los clientes utilizan el exit configurando `[network] exit-node=` con la dirección `.loki` completa en zbase32 del exit. Consulta [ideal-ux.md](ideal-ux.md).
