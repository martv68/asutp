# Демонстрация этапа 3: Suricata с модулем OPC UA

Что показываем: Suricata зарегистрировала парсер OPC UA, разбирает живой
трафик стенда в `eve.json`, правила на ключевых словах модуля срабатывают.
Формат для этапа 4 тот же: «передано сообщение — перехвачено Suricata —
сработало / не сработало правило».

Все команды ниже выполняются из папки `stand/` репозитория (там лежит
`docker-compose.yml`), в каждом терминале сначала `cd` туда. Команды с
приглашением `opcua>` вводятся внутри клиента, не в shell.

## Подготовка (заранее)

Из `stand/`:

```sh
cd ~/projects/asutp/stand                # путь к репозиторию — свой
docker compose build                    # сервер и клиент
docker compose build suricata           # 10–15 минут
docker pull nicolaka/netshoot           # если нужен Wireshark, как на этапе 2
```

Перед показом очистить логи от прошлых прогонов, иначе в `fast.log` будут
старые алерты (из `stand/`, при остановленной Suricata; на Linux — с `sudo`,
каталог принадлежит root):

```sh
rm -f suricata/logs/*
```

Если хочется показать рядом Wireshark, как на этапе 2: пятый терминал,
`./capture.sh` из `stand/`, фильтр `opcua`. Он слушает тот же `eth0`, что и
Suricata, поэтому кадр `WriteRequest` в Wireshark и запись `service: Write` в
eve.json появляются одновременно.

## Раскладка

```
┌──────────────────────┬──────────────────────┐
│ Терминал 1: клиент   │ Терминал 3: fast.log │
├──────────────────────┼──────────────────────┤
│ Терминал 2: сервер   │ Терминал 4: eve.json │
└──────────────────────┴──────────────────────┘
```

## Шаг 1. Запустить стенд и Suricata

Терминал 2, из `stand/`:

```sh
docker compose up
```

Любой другой терминал, из `stand/` (потом можно свернуть):

```sh
docker compose --profile ids up -d suricata
docker compose logs suricata | grep -E "opcua|af-packet|Engine started"
```

Ожидаемо:

```
Notice: opcua: Rust opcua parser registered.
Notice: threads: Threads created -> W: 6 FM: 1 FR: 1   Engine started.
```

(`W:` — число рабочих потоков, равно числу ядер.)

Рассказать: это Suricata 8.0.5, собранная из исходников с добавленным
Rust-парсером `opcua` (файлы `patch/applayeropcua/`); она слушает `eth0`
сервера. Строка о регистрации парсера — требование методички (рис. 9).

Терминал 3 и 4, из `stand/` (логи лежат в `stand/suricata/logs/`):

```sh
tail -f suricata/logs/fast.log
tail -f suricata/logs/eve.json | grep --line-buffered '"event_type":"opcua"' \
  | jq -c '.opcua | {msg_type, service, request_id, status, token: .request.identity_token, policy: .request.security_policy}'
```

Пока пусто: трафика нет.

## Шаг 2. Клиент: `endpoints`

Терминал 1, из `stand/`; после первой команды открывается консоль клиента,
дальнейшие шаги вводятся в ней:

```sh
docker compose exec opcua-client python client.py
opcua> endpoints
```

- Лог Suricata (`docker compose logs suricata`): `opcua: protocol detected by HELF header`.
- eve.json: четыре транзакции — `HEL`, `OPN OpenSecureChannel`,
  `MSG GetEndpoints`, `CLO CloseSecureChannel`.
- fast.log: `OPCUA OpenSecureChannel with SecurityPolicy None` (sid 9000001).

Показать: Suricata собрала пару запрос — ответ по RequestId и увидела в `OPN`
URI политики `…#None`. Правило написано на буфере `opcua.security_policy`.

## Шаг 3. `connect`

```
opcua> connect
```

- eve.json: `HEL`, `OPN`, `CreateSession`, `ActivateSession` с
  `token: "Anonymous"`, затем `Read`, `TranslateBrowsePathsToNodeIds`, `Browse`.
- fast.log: снова sid 9000001 (новый канал) и
  `OPCUA ActivateSession with Anonymous identity token` (sid 9000004).

Показать: тип маркера пользователя модуль достаёт из тела ActivateSession
(ключевое слово `opcua.identity_token`).

## Шаг 4. `read Counter` — правило не срабатывает

```
opcua> read Counter
```

- eve.json: `MSG Read`, `status: "0x00000000"`.
- fast.log: ничего нового.

Показать: чтение разобрано и залогировано, но правил на `Read` нет — это
«не отработка» в терминах задания.

## Шаг 5. `write Setpoint 42.5` и `call Reset` — срабатывают

```
opcua> write Setpoint 42.5
opcua> call Reset
```

- eve.json: `MSG Write` (при первой записи перед ним ещё `Read` DataType), `MSG Call`.
- fast.log: `OPCUA Write request` (sid 9000002), `OPCUA Call request` (sid 9000003).

Показать: правила на `opcua.service:Write` и `opcua.service:712` — одно по
имени, другое по номеру; это команды управления процессом.

## Шаг 6. `write Counter 5` — отказ по узлу

```
opcua> write Counter 5
```

- Клиент и сервер: `BadUserAccessDenied`.
- eve.json: `MSG Write`, `status: "0x00000000"`.
- fast.log: только `OPCUA Write request` (sid 9000002).

Показать: сервис Write как таковой выполнен успешно (ServiceResult Good),
а отказ `Bad_UserAccessDenied` (`0x801f0000`) лежит в массиве результатов по
узлам внутри тела ответа — его видно в Wireshark (`WriteResponse → Results`).
Модуль извлекает код результата всего сервиса (`opcua.status`), поэтому
правило на плохой ServiceResult срабатывает на отказ всего сервиса —
следующий шаг.

## Шаг 7. Подписка

```
opcua> sub Counter
opcua> unsub
```

- eve.json: `CreateSubscription`, `CreateMonitoredItems`, затем поток
  `Publish` раз в секунду со статусом Good; после `unsub` —
  `DeleteSubscriptions`. Последний `Publish`, отправленный до удаления
  подписки, сервер либо оставляет без ответа (тогда он запишется при
  `disconnect` со `status: null`), либо отвечает `ServiceFault`
  `0x80790000` (Bad_NoSubscription) — зависит от порядка сообщений.
- fast.log: обычно ничего нового; если пришёл ServiceFault — sid 9000005.

Показать: механизм подписки виден как поток транзакций `Publish`, каждая —
пара запрос и ответ по RequestId.

## Шаг 8. Кривые сообщения — события формата и ServiceFault

Отдельный терминал, из `stand/` (клиент в терминале 1 не закрывать; скрипт
копируется в контейнер клиента — так работает и в PowerShell):

```sh
docker compose cp suricata/test/send_bad_hello.py opcua-client:/tmp/
docker compose exec opcua-client python /tmp/send_bad_hello.py
```

Скрипт открывает четыре соединения: Hello с маленькими буферами, мусор после
Hello, Hello и MSG с неверным размером, и наконец Read без открытого сеанса
(Hello, OpenSecureChannel, ReadRequest с пустым AuthenticationToken).

- fast.log: `OPCUA Hello with undersized buffers` (sid 9000006),
  `OPCUA OpenSecureChannel with SecurityPolicy None` (sid 9000001) и
  `OPCUA bad ServiceResult in response` (sid 9000005).
- eve.json, `event_type: anomaly`: `opcua.buffer_too_small`,
  `opcua.invalid_header`, `opcua.invalid_message_size`.
- eve.json, `event_type: opcua`: транзакция `Read` со `status: "0x801f0000"`
  — сервер ответил `ServiceFault` (в ответе `type_id: 397`).

Показать: `opcua.status` смотрит на ServiceResult ответа, правило написано
как `opcua.status:>=0x80000000` — любой код из диапазона Bad. Запрос сервиса
без сеанса — одна из угроз из раздела 1 отчёта.

Посмотреть события (из `stand/`):

```sh
grep '"event_type":"anomaly"' suricata/logs/eve.json | jq -c '.anomaly'
```

Показать: модуль проверяет формат и выдаёт события, на которые пишутся
правила через `app-layer-event:opcua.<имя>`.

## Шаг 9. `disconnect`, `quit`

```
opcua> disconnect
opcua> quit
```

eve.json: `CloseSession`, `CLO`.

## Оффлайн-вариант (если стенд не поднимается)

Из `stand/`; поднимется только контейнер сервера (он нужен сети), результат
пишется в `stand/suricata/logs/`:

```sh
docker compose run --rm -v "$PWD/suricata/test:/pcap" suricata \
  -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/opcua.rules -k none \
  -r /pcap/stand-cycle.pcap -l /var/log/suricata
cat suricata/logs/fast.log
```

`stand/suricata/test/stand-cycle.pcap` — запись одного цикла `client.py --auto`,
хранится в git. Записать заново при работающем стенде (из `stand/`,
по образцу `capture.sh`; во втором терминале запустить
`docker compose exec opcua-client python client.py --auto`, через полминуты
остановить запись `Ctrl+C`):

```sh
docker run --rm --net container:opcua-server -v "$PWD/suricata/test:/cap" \
  nicolaka/netshoot tcpdump -i eth0 -w /cap/stand-cycle.pcap 'tcp port 4840'
```

## Завершение

В клиенте `quit`, затем из `stand/`:

```sh
docker compose --profile ids down
```

## Если что-то не так

- В `fast.log` пусто, в `eve.json` нет `opcua`: Suricata запущена после
  клиента — для соединений, подхваченных с середины, прикладной уровень не
  запускается (`stream.midstream: no`). Выполнить в клиенте `disconnect` и
  `connect` заново.
- `docker compose logs suricata` ругается на правило: ошибка в
  `rules/opcua.rules`, строка указана в сообщении; после правки —
  `docker compose --profile ids restart suricata`.
- Suricata видит пакеты, но ничего не разбирает: проверить, что в команде
  контейнера есть `-k none` (контрольные суммы).
