= Модуль разбора OPC UA для Suricata <chap:module>

== Подключение модуля <sec:module-template>

При разработке использовались заготовки, созданные скриптом Suricata
`setup-app-layer.py`. Разбор шаблонного формата заменён разбором OPC UA.
Модуль хранится в `stand/suricata/patch/applayeropcua/`, изменения ядра --
в `core.patch`. Скрипт `apply.sh` применяет патч и копирует файлы модуля
в исходники Suricata перед сборкой.

Назначение файлов модуля приведено в таблице
#ref(<tab:module-files>, supplement: none).

#figure(
  table(
    columns: (auto, 1fr),
    inset: 5pt,
    [*Файл*], [*Изменение*],
    [parser.rs], [Разбор заголовков и тел сообщений, таблицы сервисов и проверки формата.],
    [opcua.rs], [Определение протокола, состояние потока, транзакции, события и регистрация парсера.],
    [detect.rs], [Регистрация ключевых слов для правил и получение проверяемых полей.],
    [logger.rs], [Запись разобранных транзакций в eve.json.],
    [mod.rs], [Подключение частей модуля.],
  ),
  caption: [Файлы разработанного модуля],
) <tab:module-files>

В ядре изменены `rust/src/lib.rs`, `src/app-layer-protos.h`,
`src/app-layer.c` и `src/app-layer-parser.c`: добавлены идентификатор
ALPROTO_OPCUA, имя протокола и вызов регистрации парсера.
В `src/detect-engine-register.c` подключены ключевые слова,
в `src/output.c` -- журнал транзакций.
В `suricata.yaml.in` добавлены настройки OPC UA и вывод его событий.

== Определение протокола и разбор сообщений <sec:module-parser>

Функция `probe_header()` проверяет тип сообщения, тип фрагмента и допустимость
заявленного размера. Поддерживаются заголовки HEL, ACK, ERR, RHE, OPN, MSG
и CLO. Основной порт определения протокола -- 4840. При опознании потока
модуль пишет сообщение `opcua: protocol detected by …`.

Парсер извлекает размеры буферов и EndpointUrl из Hello, политику
и режим безопасности из OpenSecureChannel, тип сервиса из сообщений MSG.
В ответах извлекается общий ServiceResult, в ActivateSession -- тип
маркера пользователя. Запросы и ответы объединяются по RequestId,
а фрагменты сообщений собираются перед разбором.

Проверки формата создают события, например `buffer_too_small`,
`invalid_header` и `invalid_message_size`. Правила используют их через
`app-layer-event:opcua.<имя>`.

Модуль предоставляет пять числовых ключевых слов --
`opcua.msg_type`, `opcua.service`, `opcua.status`,
`opcua.security_mode`, `opcua.identity_token` -- и два строковых буфера,
`opcua.security_policy` и `opcua.endpoint_url`.
Имена сервисов в правилах преобразуются в числовые идентификаторы,
поэтому условие `opcua.service:Call` соответствует CallRequest.

== Сборка и проверка <sec:module-build>

Dockerfile загружает Suricata 8.0.5, применяет патч, выполняет
`autogen.sh`, `configure`, `make` и установку в конечный образ.
Правила подключаются параметром `-S`. Параметр `-k none` позволяет
анализировать трафик контейнеров с отложенным вычислением контрольных сумм.

На рисунках #ref(<fig:registered>, supplement: none) и
#ref(<fig:yaml>, supplement: none) показаны регистрация парсера,
загрузка десяти правил без ошибок и включение протокола.

#figure(
  image("assets/suricata_registered.png", width: 100%),
  caption: [Регистрация модуля и запуск Suricata],
) <fig:registered>

#figure(
  image("assets/suricata_yaml.png", width: 100%),
  caption: [Настройки OPC UA в suricata.yaml],
) <fig:yaml>

Сработавшие правила записываются в fast.log. Журнал eve.json содержит
разобранные транзакции, алерты и ошибки формата.
