# Настройка exit

> *Примечание: эта документация была автоматически переведена с помощью Google Gemini Neon Extra.*

Exit — это клиент. Создайте клиентскую конфигурацию командой `llarpd -g` и запускайте `llarpd` без `-r`. Такие опции, как `exit`, `keyfile`, `reachable`, `paths` и `exit-node`, предназначены только для клиентов; конфигурация relay их игнорирует.

Чтобы настроить LLARP в качестве выходного узла (exit), добавьте в `llarpd.ini` примерно следующее:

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

`hops` должно быть от 1 до 8 (по умолчанию 4). `paths` должно быть от 3 до 8 (по умолчанию 6). `reachable` по умолчанию равно `true`.

После загрузки конфигурации `llarpd` переходит в каталог данных, поэтому относительный путь `keyfile` разрешается относительно этого каталога. Абсолютный путь используется как есть. Сам каталог данных должен уже существовать.

После запуска демона включите маршрутизацию и NAT от имени root. Замените `eth0` на интерфейс для выхода в Интернет и укажите префикс, совпадающий с `ifaddr`:

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

Клиенты подключаются к exit, задавая `[network] exit-node=` равным полному zbase32-адресу `.loki` выходного узла. См. [ideal-ux.md](ideal-ux.md).
