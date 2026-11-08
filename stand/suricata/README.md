# Модуль OPC UA для Suricata 8.0.5 (этап 3)

Suricata — система обнаружения вторжений (IDS). Она слушает сетевой трафик,
разбирает его по протоколам и сверяет с правилами; на совпадение пишет
алерт. Из коробки Suricata знает HTTP, DNS, Modbus, DNP3 и другие протоколы,
но не OPC UA. Этот модуль учит её OPC UA: Suricata начинает опознавать
протокол, понимать его сообщения и даёт ключевые слова, из которых пишутся
правила вроде «клиент открыл канал без шифрования» или «кто-то записал
значение в узел».

Модуль собран в Docker-образ и подключён к стенду из `stand/` (сервер и
клиент asyncua из этапа 2).

## Как это работает

Путь пакета внутри Suricata, чтобы было понятно, где здесь модуль:

1. **Захват.** Suricata слушает сетевой интерфейс и собирает TCP-пакеты в
   потоки (flow) — одно TCP-соединение клиента с сервером.
2. **Опознание протокола.** На первых байтах каждого потока Suricata по очереди
   спрашивает все парсеры: «это твой протокол?». Наш модуль отвечает «да»,
   если байты похожи на заголовок OPC UA (см. ниже).
3. **Разбор.** Дальше поток отдаётся модулю. Он читает сообщения OPC UA и
   складывает их в **транзакции** — пары «запрос клиента + ответ сервера».
   Из каждого сообщения извлекаются поля: тип, сервис, код результата и т. д.
4. **Правила.** Для каждой транзакции Suricata проверяет правила из файла
   `.rules`. Правило — одна строка: кого ловим (адреса, порты, направление)
   и условия на поля (**ключевые слова**). Ключевые слова `opcua.*` добавляет
   этот модуль.
5. **Логи.** Сработавшие правила попадают в `fast.log` (одна строка на алерт)
   и в `eve.json` (JSON). Туда же, в `eve.json`, модуль пишет каждую транзакцию
   OPC UA целиком, даже если ни одно правило не сработало — по этим записям
   видно, что именно Suricata поняла из трафика.

Суть этапа 3 — пункты 2, 3 и ключевые слова для пункта 4. Правила (пункт 4)
пишет этап 4.

## Состав папки

| Путь | Что это |
|------|---------|
| `Dockerfile` | Сборка Suricata 8.0.5 из исходников с нашим модулем, образ `suricata-opcua` |
| `patch/applayeropcua/*.rs` | Сам модуль на Rust: `parser.rs` разбирает байты сообщений, `opcua.rs` опознаёт протокол и ведёт транзакции, `detect.rs` — ключевые слова для правил, `logger.rs` — запись в `eve.json` |
| `patch/core.patch` | Небольшие правки в самой Suricata, чтобы она знала о модуле (регистрация, порт по умолчанию, настройка) |
| `patch/apply.sh` | Накладывает патч и модуль на чистые исходники Suricata 8.0.5; его выполняет `Dockerfile` |
| `rules/opcua.rules` | Правила. Сейчас семь проверочных для этапа 3, правила этапа 4 дописывать сюда |
| `test/send_bad_hello.py` | Скрипт, который шлёт серверу некорректные сообщения OPC UA и запрос без сеанса — для показа событий и ServiceFault |
| `test/stand-cycle.pcap` | Запись трафика одного прогона `client.py --auto`, чтобы проверять без живого стенда |
| `demo.md` | Сценарий показа по шагам: что ввести в клиенте и что появится в логах |
| `logs/` | Логи работающей Suricata (создаётся при запуске, в git не попадает) |

## Сборка и запуск

Все команды в этом разделе выполняются из папки `stand/`, где лежит
`docker-compose.yml`. Нужен Docker с доступом в интернет при сборке, около
5 ГБ места на диске и не меньше 4 ГБ памяти у Docker. Первая сборка — 10–15
минут: Suricata компилируется из исходников. Любое изменение в `patch/`
требует такой же полной пересборки.

```sh
cd stand
docker compose build suricata              # 10–15 минут при первой сборке
docker compose up -d                       # сервер и клиент стенда
docker compose --profile ids up -d suricata
tail -f suricata/logs/fast.log
```

Сервис `suricata` в `docker-compose.yml` помечен профилем `ids`, поэтому
обычный `docker compose up` его не поднимает — только с `--profile ids`.
Контейнер работает в том же сетевом пространстве, что и `opcua-server`, и
слушает его интерфейс, поэтому видит весь трафик между клиентом и сервером
без дополнительной настройки. Флаг `-k none` в команде запуска отключает
проверку контрольных сумм TCP: внутри Docker их считает ядро уже после
захвата, и без флага Suricata считала бы весь трафик повреждённым.

Suricata надо запускать раньше клиента: соединение, которое началось до её
старта, она не разбирает. Если клиент уже подключён — `disconnect` и `connect`.

Убедиться, что модуль загрузился:

```sh
docker compose logs suricata | grep -i opcua
#   Notice: opcua: Rust opcua parser registered.
#   ... 7 rules successfully loaded ...
```

Прогнать сценарий клиента и смотреть, что видит Suricata (три терминала):

```sh
docker compose exec opcua-client python client.py --auto
tail -f suricata/logs/fast.log
tail -f suricata/logs/eve.json | grep --line-buffered '"event_type":"opcua"' | jq -c '.opcua | {msg_type, service, status, request_id}'
```

`jq` форматирует JSON и ставится отдельно (`brew install jq`, `apt install jq`,
`choco install jq`); без него хватит `grep '"event_type":"opcua"' suricata/logs/eve.json`.

Некорректные сообщения и запрос без сеанса (скрипт копируется в контейнер
клиента, так работает и в PowerShell):

```sh
docker compose cp suricata/test/send_bad_hello.py opcua-client:/tmp/
docker compose exec opcua-client python /tmp/send_bad_hello.py
```

Проверка по записи трафика без живого клиента (поднимется только контейнер
сервера, он нужен для сети; результат — в `suricata/logs/`):

```sh
docker compose run --rm -v "$PWD/suricata/test:/pcap" suricata \
  -c /etc/suricata/suricata.yaml -S /etc/suricata/rules/opcua.rules -k none \
  -r /pcap/stand-cycle.pcap -l /var/log/suricata
```

После правок в `rules/opcua.rules` Suricata перезапускается командой
`docker compose --profile ids restart suricata`. Если в правиле ошибка,
Suricata напишет об этом в `docker compose logs suricata` с номером строки.

Остановить всё: `docker compose --profile ids down` (без `--profile ids`
контейнер Suricata продолжит работать).

Особенности платформ. Linux: папку `logs/` создаёт Docker от root, чистить
её — `sudo rm -f suricata/logs/*`. Windows: команды работают в PowerShell,
кроме `tail -f` и `grep` — вместо них `Get-Content -Wait suricata\logs\fast.log`
и `Select-String`.

## Какие логи и что в них

Все четыре файла лежат в `stand/suricata/logs/`.

| Файл | Что в нём |
|---|---|
| `fast.log` | Одна строка на каждое сработавшее правило: время, текст из `msg`, адреса. Главный файл для показа |
| `eve.json` | Всё подробно, по одному JSON-объекту в строке. `"event_type":"alert"` — сработавшие правила, `"event_type":"opcua"` — каждая транзакция OPC UA с разобранными полями, `"event_type":"anomaly"` — ошибки формата, которые нашёл модуль |
| `suricata.log` | Служебный лог самой Suricata: загрузка модуля, количество правил, ошибки в правилах, строки «protocol detected» при опознании OPC UA |
| `stats.log` | Счётчики раз в несколько секунд: пакетов, потоков, алертов |

## Что модуль понимает в трафике

**Опознание протокола.** Каждое сообщение OPC UA начинается с заголовка из
восьми байт: три буквы типа (`HEL`, `ACK`, `ERR`, `RHE`, `OPN`, `MSG`, `CLO`),
один байт типа фрагмента (`F` — целое сообщение, `C` — часть, `A` — отмена)
и размер. Модуль смотрит на первое сообщение в каждом направлении потока и
признаёт поток OPC UA, если заголовок правильный и размер правдоподобный.
Опознание пишется в `suricata.log`: `opcua: protocol detected by HELF header`.

Suricata пробует опознать OPC UA только на порту 4840 (настройка
`detection-ports` в `suricata.yaml`). Если сервер слушает другой порт, его
надо добавить в эту настройку: `dp: 4840, 4841`.

**Разбор сообщений.** Что извлекается из каждого типа:

| Тип | Что это в OPC UA | Что извлекается |
|---|---|---|
| `HEL` | Hello — клиент начинает соединение | размеры буферов, адрес сервера (EndpointUrl) |
| `ACK` | Acknowledge — сервер принял Hello | размеры буферов |
| `ERR` | Error — сервер отказал | код ошибки, текст |
| `RHE` | ReverseHello — обратное подключение, сервер звонит клиенту | EndpointUrl |
| `OPN` | OpenSecureChannel — открытие защищённого канала | политика безопасности (URI вида `…/SecurityPolicy#None`), режим безопасности, номер канала, TokenId |
| `MSG` | обычный запрос или ответ внутри канала | номер канала, TokenId, SequenceNumber, RequestId, **сервис** (Read, Write, Call…), RequestHandle, код результата ответа (ServiceResult), в ActivateSession — тип маркера пользователя |
| `CLO` | CloseSecureChannel — закрытие канала | то же, что у `MSG` |

Сервис — это «что именно просит клиент»: прочитать узел, записать, вызвать
метод, создать подписку. В сообщении он закодирован числом (идентификатор
типа запроса), модуль переводит число в имя.

**Транзакции.** Запрос и ответ объединяются в одну транзакцию: `HEL` с
`ACK` или `ERR`, `OPN` с `OPN`, `MSG` с `MSG` по общему RequestId (ответы
могут приходить не в том порядке, в каком ушли запросы). `CLO` и `RHE`
ответа не имеют. Сообщение, разбитое на несколько фрагментов (`C`…`F`),
собирается в одну транзакцию.

**Защищённый канал.** Если сервер согласился на политику безопасности не
None, тела сообщений `MSG` зашифрованы. Модуль читает из них заголовки
(тип, канал, TokenId); сервис и результат в таком канале не видны никому,
включая Suricata, и правила на них не сработают.

## Как писать правила

Правило Suricata — одна строка. Разберём первое правило из `rules/opcua.rules`:

```
alert opcua any any -> any any (msg:"OPCUA OpenSecureChannel with SecurityPolicy None"; flow:to_server; opcua.msg_type:OPN; opcua.security_policy; content:"#None"; endswith; sid:9000001; rev:1;)
```

| Часть | Смысл |
|---|---|
| `alert` | действие — записать алерт |
| `opcua` | протокол: правило проверяется только на потоках, опознанных как OPC UA |
| `any any -> any any` | адрес и порт источника, адрес и порт назначения; можно сузить до `172.28.0.20 any -> 172.28.0.10 4840` |
| `msg:"…"` | текст, который попадёт в `fast.log` |
| `flow:to_server` | смотреть запросы клиента (`to_client` — ответы сервера) |
| `opcua.msg_type:OPN` | условие на тип сообщения |
| `opcua.security_policy; content:"#None"; endswith;` | «буферное» ключевое слово: выбрать строку политики безопасности и проверить, что она заканчивается на `#None` |
| `sid`, `rev` | уникальный номер правила и его версия, обязательны |

Направление `flow` указывать всегда: ключевые слова смотрят на запрос при
`to_server` и на ответ при `to_client`, а без `flow` правило проверится на
обоих и даст два алерта на одну транзакцию.

Ключевые слова модуля:

| Ключевое слово | Что проверяет | Значения | Пример |
|---|---|---|---|
| `opcua.msg_type` | тип сообщения | `HEL`, `ACK`, `ERR`, `RHE`, `OPN`, `MSG`, `CLO` | `opcua.msg_type:OPN;` |
| `opcua.service` | сервис запроса (у ответа — сервис запроса, на который он пришёл) | имя (`Write`, `ActivateSession`; регистр и подчёркивания не важны) или числовой id запроса | `opcua.service:Write;` `opcua.service:712;` `opcua.service:!Publish;` |
| `opcua.status` | код результата ответа (ServiceResult) или код из `ERR`; коды `Bad_*` начинаются с `0x8` | число или hex, сравнения `>=`, `<`, диапазоны | `opcua.status:0x801f0000;` `opcua.status:>=0x80000000;` |
| `opcua.security_mode` | режим безопасности из запроса `OPN` | `None` (1), `Sign` (2), `SignAndEncrypt` (3) | `opcua.security_mode:None;` |
| `opcua.identity_token` | как клиент представился в ActivateSession | `Anonymous` (321), `UserName` (324), `X509` (327), `Issued` (940) | `opcua.identity_token:Anonymous;` |
| `opcua.security_policy` | буфер: URI политики безопасности из `OPN` | строка для `content`, `pcre` | `opcua.security_policy; content:"#Basic128Rsa15";` |
| `opcua.endpoint_url` | буфер: адрес сервера из `HEL`/`RHE` | строка для `content`, `pcre` | `opcua.endpoint_url; content:"opc.tcp://"; startswith;` |

Имена сервисов для `opcua.service`: ServiceFault, FindServers, GetEndpoints,
RegisterServer, OpenSecureChannel, CloseSecureChannel, CreateSession,
ActivateSession, CloseSession, Cancel, AddNodes, AddReferences, DeleteNodes,
DeleteReferences, Browse, BrowseNext, TranslateBrowsePathsToNodeIds,
RegisterNodes, UnregisterNodes, QueryFirst, QueryNext, Read, HistoryRead,
Write, HistoryUpdate, Call, CreateMonitoredItems, ModifyMonitoredItems,
SetMonitoringMode, SetTriggering, DeleteMonitoredItems, CreateSubscription,
ModifySubscription, SetPublishingMode, Publish, Republish,
TransferSubscriptions, DeleteSubscriptions.

**События формата.** Когда модуль видит сообщение, нарушающее формат OPC UA,
он ставит на транзакцию событие. На событие пишется правило через
`app-layer-event:opcua.<имя>;` (пример — sid 9000006 в `rules/opcua.rules`).
Такие сообщения настоящий клиент не шлёт, поэтому событие само по себе
признак атаки или сломанного ПО.

| Событие | Когда |
|---|---|
| `invalid_header` | в заголовке неизвестный тип сообщения или фрагмента |
| `invalid_message_size` | размер в заголовке меньше минимально возможного |
| `message_too_large` | размер больше буфера, о котором договорились в `HEL`/`ACK` |
| `buffer_too_small` | клиент в `HEL` предложил буфер меньше 8192 байт (минимум по стандарту) |
| `string_too_long` | длина строки или массива выходит за пределы сообщения |
| `malformed_body` | тело сообщения не разбирается по правилам OPC UA Binary |
| `unknown_service` | идентификатор сервиса не из стандартного набора |
| `unexpected_response` | ответ, для которого не было запроса |
| `too_many_transactions` | больше 256 запросов без ответа в одном соединении |
| `data_after_gap_dropped` | после потери части TCP-данных не найдено начало следующего сообщения |

Вместе с `opcua.*` работают обычные ключевые слова Suricata:
`threshold` — сработать только при N событиях за T секунд (подбор пароля,
разведка, DoS); `app-layer-protocol:opcua` — «это OPC UA», полезно с портом
`!4840` в заголовке; адреса и порты в заголовке правила. Адреса на стенде:
клиент `172.28.0.20`, сервер `172.28.0.10`.

## Угрозы из раздела 1 отчёта и чем их ловить

Подсказка для этапа 4: какие ключевые слова соответствуют угрозам из
раздела 1 и как это воспроизвести на стенде.

| Угроза | Чем выразить | Как воспроизвести |
|---|---|---|
| Канал без защиты: политика None | `opcua.security_policy; content:"#None"; endswith;` или `opcua.security_mode:None` | любой `connect` |
| Анонимный вход | `opcua.identity_token:Anonymous` | `connect` |
| Устаревшие политики Basic128Rsa15, Basic256 | `opcua.security_policy; content:"#Basic128Rsa15";` | клиент стенда шлёт только None; показать на правиле «не сработало» |
| Запись и вызов методов с недоверенных узлов | `opcua.service:Write` / `opcua.service:Call` плюс адрес источника в заголовке (`!172.28.0.20`) | `write`, `call` в клиенте; чужой адрес — запуск клиента из третьего контейнера |
| Изменение адресного пространства | `opcua.service:AddNodes`, `DeleteNodes`, `AddReferences`, `DeleteReferences` | у клиента стенда таких команд нет; правило «не сработало» или свой скрипт |
| Разведка: FindServers, GetEndpoints, массовый Browse | `opcua.service:GetEndpoints` с чужого адреса; `opcua.service:Browse` с `threshold` | `endpoints`, `browse` |
| Подбор пароля: серия отказов ActivateSession | `flow:to_client; opcua.service:ActivateSession; opcua.status:>=0x80000000; threshold:…` | сервер стенда анонимный; ответ с ошибкой вообще — `test/send_bad_hello.py` |
| Отказ в обслуживании: много соединений или сеансов | `opcua.msg_type:HEL` или `opcua.service:CreateSession` с `threshold` | цикл `--auto` с малой паузой |
| Некорректные поля в сообщениях | `app-layer-event:opcua.invalid_header` и другие события из таблицы выше | `test/send_bad_hello.py` |
| Запрос без сеанса | `flow:to_client; opcua.status:>=0x80000000` | `test/send_bad_hello.py`, случай 4 |
| OPC UA между чужими узлами или на чужом порту | адреса в заголовке правила; `app-layer-protocol:opcua` с портом `!4840` (порт нужно добавить в `detection-ports`) | адреса — да; порт — нужен второй сервер |

## Запись транзакции в eve.json

Пример записи для запроса Write и ответа на него:

```json
{"timestamp":"2026-11-08T12:11:06.213757+0000","event_type":"opcua",
 "src_ip":"172.28.0.20","src_port":50842,"dest_ip":"172.28.0.10","dest_port":4840,"proto":"TCP",
 "opcua":{"msg_type":"MSG","channel_id":7,"request_id":17,"service":"Write","status":"0x00000000",
   "request":{"msg_type":"MSG","chunk_type":"F","size":108,"channel_id":7,"token_id":13,
              "sequence_number":17,"request_id":17,"type_id":673,"service":"Write","kind":"request","request_handle":17},
   "response":{"msg_type":"MSG","chunk_type":"F","size":64,"channel_id":7,"token_id":13,
               "sequence_number":17,"request_id":17,"type_id":676,"service":"Write","kind":"response",
               "request_handle":17,"service_result":"0x00000000"}}}
```

Верхний уровень `opcua` — сводка по транзакции: тип, канал, RequestId,
сервис и код результата (`status`, `0x00000000` — успех). Внутри `request` и
`response` — всё, что извлечено из каждого сообщения; `type_id` — числовой
идентификатор типа запроса или ответа, `kind` — запрос это или ответ.
У `HEL`/`ACK` вместо этого будут `receive_buffer_size`, `send_buffer_size`,
`endpoint_url`; у `OPN` — `security_policy`, `security_mode`; у `ERR` —
`error_code`, `error_reason`; у ActivateSession — `identity_token`.

## Соответствие методичке (этап 3)

Для автора отчёта: где в модуле то, что просит методичка.

| Методичка | Где в модуле |
|---|---|
| `setup-app-layer.py --parser` (рис. 1–2) | скрипт из Suricata запускался как `python3 scripts/setup-app-layer.py OpcUa` и `--detect OpcUa security_policy`; он создал заготовки файлов и вписал регистрацию в ядро, заготовки затем переписаны |
| Константа-сигнатура и `probe()` по ней (рис. 3–5) | `parser.rs`: список `MessageType::ALL` из семи трёхбуквенных тегов и `probe_header()`; `opcua.rs`: `probe()`. Вместо одной сигнатуры — семь, потому что первое сообщение зависит от направления (`HEL` от клиента, `ACK` от сервера) |
| Порт по умолчанию в `SCRegister…Parser` (рис. 6) | `opcua.rs`: `default_port "[4840]"`; действующий список портов — `detection-ports` в `suricata.yaml.in` |
| Probing-парсер пишет в лог факт опознания (рис. 7) | `opcua.rs`: `opcua_probing_parser` → `SCLogNotice!("opcua: protocol detected by …")` |
| `enabled: yes` в `app-layer.protocols` (рис. 8) | `suricata.yaml.in`, секция `opcua` |
| Подключение правил через `rule-files` | файл правил передаётся флагом `-S` в `docker-compose.yml` — то же самое для одного файла |
| «Rust … parser registered» (рис. 9) | `Notice: opcua: Rust opcua parser registered.` в `suricata.log` |
| Тестовый пакет через Python-сокет (рис. 10) | `test/send_bad_hello.py` |
| Сборка `./autogen.sh && ./configure && make` | те же команды внутри `Dockerfile` на Ubuntu 24.04 |

## Что менялось в Suricata (для раздела 3 отчёта)

Скрипт `setup-app-layer.py` создал папку `rust/src/applayeropcua/` с
шаблонными файлами и вписал регистрацию модуля в семь файлов ядра Suricata.
Шаблонные файлы переписаны под OPC UA целиком, правки ядра остались почти
как сделал скрипт. Полный diff ядра — `patch/core.patch`, модуль —
`patch/applayeropcua/`.

| Файл | Изменение |
|---|---|
| `rust/src/applayeropcua/parser.rs` | Новый. Разбор заголовка и тел сообщений OPC UA, таблицы сервисов, режимов безопасности и маркеров пользователя с именами для правил и логов; юнит-тесты, в том числе на байтах, записанных со стенда |
| `rust/src/applayeropcua/opcua.rs` | Новый. Опознание протокола, состояние соединения, транзакции, события, регистрация модуля в Suricata (`SCRegisterOpcUaParser`); юнит-тесты |
| `rust/src/applayeropcua/detect.rs` | Новый. Семь ключевых слов для правил (`SCDetectOpcUaRegister`) |
| `rust/src/applayeropcua/logger.rs` | Новый. Запись транзакций в `eve.json` (`SCOpcUaLoggerLog`) |
| `rust/src/applayeropcua/mod.rs` | Новый. Объявление подмодулей |
| `rust/src/lib.rs` | подключение `applayeropcua` |
| `src/app-layer-protos.h` | константа протокола `ALPROTO_OPCUA` |
| `src/app-layer.c` | имя протокола `opcua` для правил и логов |
| `src/app-layer-parser.c` | вызов регистрации парсера |
| `src/detect-engine-register.c` | вызов регистрации ключевых слов |
| `src/output.c` | регистрация логгера `opcua` для `eve.json` |
| `suricata.yaml.in` | секция `opcua` с портом 4840 в `app-layer.protocols`, тип `opcua` в списке `eve-log` |

Юнит-тесты модуля — 19 штук: разбор каждого типа сообщения, запрос и ответ
Read, ServiceFault, ActivateSession, фрагменты, неполные и битые данные,
имена сервисов в разных написаниях, спаривание запросов с ответами,
защищённый канал, лимит транзакций, ресинхронизация после потери данных.

## Как пересобрать модуль (если менять код)

Исходники Suricata с наложенным модулем в git репозитория не лежат. Получить
их с нуля (из любой папки, здесь — из домашней):

```sh
cd ~
mkdir -p suricata-src && cd suricata-src
git clone --branch suricata-8.0.5 --depth 1 https://github.com/OISF/suricata
cd suricata
~/projects/asutp/stand/suricata/patch/apply.sh .      # путь к репозиторию asutp — свой
```

Юнит-тесты запускаются в контейнере с зависимостями сборки, исходники
подключаются как том. Образ зависимостей собирается из `stand/`:

```sh
cd ~/projects/asutp/stand
docker build --target deps -t suricata-opcua:deps suricata
docker run --rm -v ~/suricata-src/suricata:/src -w /src suricata-opcua:deps \
  sh -c './autogen.sh && ./configure && make -C rust check'
```

Первый запуск компилирует всё, это минут десять; повторные — около минуты.

После правок в `rust/src/applayeropcua/` перенести их в репозиторий (из корня
клона; путь к `asutp` — свой) и пересобрать образ стенда:

```sh
cd ~/suricata-src/suricata
git diff -- rust/src/lib.rs src suricata.yaml.in > ~/projects/asutp/stand/suricata/patch/core.patch
cp rust/src/applayeropcua/*.rs ~/projects/asutp/stand/suricata/patch/applayeropcua/
cd ~/projects/asutp/stand && docker compose build suricata
```
