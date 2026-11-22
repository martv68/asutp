= Правила Suricata <chap:rules>

== Перечень правил <sec:rules-list>

Реализовано десять правил в `stand/suricata/rules/opcua.rules`.
Перед каждым правилом дан комментарий о его назначении.
Все правила используют действие alert. Условия перечислены
в таблице #ref(<tab:rules>, supplement: none).

#figure(
  table(
    columns: (auto, 1fr, 1fr),
    inset: 4pt,
    [*SID*], [*Назначение*], [*Условие*],
    [1000001], [Канал с политикой None], [OPN, SecurityPolicyUri заканчивается на `#None`.],
    [1000002], [Контроль записи значений], [Запрос сервиса Write.],
    [1000003], [Контроль вызова методов], [Запрос сервиса Call.],
    [1000004], [Анонимная активация сеанса], [ActivateSession с маркером Anonymous.],
    [1000005], [Ошибочный ответ], [ServiceResult или код ERR ≥ 0x80000000.],
    [1000006], [Малые буферы Hello], [Событие buffer_too_small.],
    [1000007], [Обнаружение конечных точек], [Запрос GetEndpoints.],
    [1000008], [Частое перечисление узлов], [Пять Browse с одного IP за десять секунд.],
    [1000009], [Попытка изменения структуры], [Запрос AddNodes.],
    [1000010], [Недопустимый размер сообщения], [Событие invalid_message_size.],
  ),
  caption: [Правила обнаружения OPC UA],
) <tab:rules>

Ниже приведён текст всех десяти правил из файла opcua.rules.
Для удобства чтения параметры каждого правила перенесены на отдельные строки.

#for rule in read("../stand/suricata/rules/opcua.rules").split("\n") {
  if rule.starts-with("alert ") {
    let formatted = rule.trim().replace(" (", " (\n  ").replace("; ", ";\n  ").replace(";)", ";\n)")
    block(width: 100%, breakable: false, above: 6pt, below: 6pt)[
      #set text(font: "Courier New", size: 9pt)
      #set par(justify: false, first-line-indent: 0pt, leading: 0.5em)
      #raw(formatted, block: true)
    ]
  }
}

В правилах на запросы используется `flow:to_server`, на ошибочные ответы --
`flow:to_client`. SID связывает условие с записью в журнале.
Для Browse параметр `threshold:type both, track by_src, count 5, seconds 10`
задаёт порог и ограничивает частоту алертов.

Write, Call и GetEndpoints встречаются в штатном обмене.
Алерты этих правил фиксируют операции для контроля. Оценка их опасности
зависит от прав клиента и регламента работы.

== Проверка срабатывания <sec:rules-check>

Проверки выполнены на живом стенде. Сопоставлялись команда клиента,
пакеты Wireshark и алерты fast.log.

*Открытие канала и обнаружение сервера.* Команда endpoints получила описание
конечной точки. Сработали правила 1000001 и 1000007
(рисунок #ref(<fig:endpoint-alerts>, supplement: none)).
Пример OpenSecureChannel приведён на рисунке
#ref(<fig:opn-wire>, supplement: none). Эти два снимка относятся к отдельным
вызовам endpoints.

#figure(
  image("assets/endpoints_client_alerts.png", width: 100%, height: 66mm, fit: "contain"),
  caption: [Запрос endpoints и алерты 1000001 и 1000007],
) <fig:endpoint-alerts>

#figure(
  image("assets/rule_01_wireshark.png", width: 100%),
  caption: [Сообщение OpenSecureChannel с URI политики None],
) <fig:opn-wire>

*Анонимный вход.* После connect клиент активировал сеанс.
Suricata определила маркер Anonymous и сформировала алерт 1000004
(рисунок #ref(<fig:anonymous>, supplement: none)).
В ActivateSessionRequest в Wireshark виден анонимный маркер
(рисунок #ref(<fig:anonymous-wire>, supplement: none)).

#figure(
  image("assets/rule_04_client_alerts.png", width: 100%),
  caption: [Подключение клиента и обнаружение анонимного входа],
) <fig:anonymous>

#figure(
  image("assets/rule_04_wireshark.png", width: 100%, height: 82mm, fit: "contain"),
  caption: [ActivateSessionRequest с анонимным маркером],
) <fig:anonymous-wire>

*Чтение без алерта.* Команда read Counter вернула 494.
Новых строк в fast.log не появилось, последними остались алерты
предыдущего подключения (рисунок #ref(<fig:read>, supplement: none)).
Операция чтения не соответствует условиям десяти правил.

#figure(
  image("assets/read_no_alert.png", width: 100%, height: 76mm, fit: "contain"),
  caption: [Чтение Counter без нового алерта],
) <fig:read>

*Запись значения.* Команда write Setpoint 67 завершилась со статусом Good.
Контрольное чтение вернуло 67.0. На WriteRequest сработало правило 1000002
(рисунки #ref(<fig:write>, supplement: none) и
#ref(<fig:write-wire>, supplement: none)).

#figure(
  image("assets/rule_02_client_alerts.png", width: 100%),
  caption: [Запись и чтение уставки, алерт 1000002],
) <fig:write>

#figure(
  image("assets/rule_02_wireshark.png", width: 100%, height: 85mm, fit: "contain"),
  caption: [WriteRequest к узлу Setpoint],
) <fig:write-wire>

*Вызов метода.* Команда call Reset вернула True, а чтение через две секунды
показало Counter = 2. Suricata сформировала алерт 1000003
(рисунки #ref(<fig:call>, supplement: none) и
#ref(<fig:call-wire>, supplement: none)).

#figure(
  image("assets/rule_03_client_alerts.png", width: 100%),
  caption: [Вызов Reset, проверка счётчика и алерт 1000003],
) <fig:call>

#figure(
  image("assets/rule_03_wireshark.png", width: 100%, height: 80mm, fit: "contain"),
  caption: [CallRequest с идентификаторами Device и Reset],
) <fig:call-wire>

*Частый просмотр узлов.* После одиночного Browse выполнены пять запросов
с 23:50:47.860 до 23:50:50.229. На пятом запросе появилось предупреждение
1000008 (рисунок #ref(<fig:browse>, supplement: none)).
Это подтверждает срабатывание порога в десять секунд.

#figure(
  image("assets/rule_08_client_alerts.png", width: 100%, height: 102mm, fit: "contain"),
  caption: [Серия Browse и алерт 1000008],
) <fig:browse>

*Добавление узла.* Тест через asyncua запросил создание папки RulesCheckFolder.
Сервер ответил ServiceFault с BadUserAccessDenied. Правило 1000009
зафиксировало AddNodes, правило 1000005 -- ошибочный ответ
(рисунок #ref(<fig:add>, supplement: none)).
Алерт на запрос возникает независимо от успешности добавления.

#figure(
  image("assets/rule_09_client_alerts.png", width: 100%),
  caption: [Отказ на AddNodes и алерты 1000009 и 1000005],
) <fig:add>

*Некорректные сообщения.* Скрипт send_bad_hello.py открывает отдельные
TCP-соединения и отправляет заранее подготовленные сообщения через сокет.
Так можно проверить данные, которые штатный клиент автоматически формирует
в корректном виде. Скрипт выводит тип и длину отправленного сообщения,
а также начало полученного ответа. Проверены четыре случая.

+ *Малые буферы Hello.* После установки TCP-соединения клиент отправляет
  Hello (HEL), чтобы согласовать параметры обмена. В тесте размеры буферов
  приёма и передачи указаны равными 1024 байтам. Парсер сравнивает их
  с порогом 8192 байта, установленным для условий стенда, и создаёт событие
  `opcua.buffer_too_small`. На него срабатывает правило 1000006.
  Ответ ACK означает, что сервер ответил на Hello; Suricata отдельно
  зафиксировала отклонение параметров.
+ *Неизвестный заголовок.* После корректного Hello отправляются 16 байт
  с началом `XXXF`. Тип сообщения XXX протоколом не предусмотрен.
  Парсер создаёт событие `opcua.invalid_header`. Отдельного правила
  на это событие в наборе нет. Правильный Hello перед ним позволяет
  Suricata сначала распознать поток как OPC UA.
+ *Недопустимый размер MSG.* После корректного Hello отправляется
  сообщение `MSGF` с полем MessageSize = 12 и общей длиной 12 байт.
  Поле включает заголовки сообщения, поэтому для MSG в данном парсере
  требуется минимум 24 байта. Парсер обнаруживает невозможный размер,
  создаёт событие `opcua.invalid_message_size`, и срабатывает
  правило 1000010.
+ *Чтение без сеанса.* Клиент выполняет Hello и OpenSecureChannel,
  затем отправляет ReadRequest с пустым AuthenticationToken, пропустив
  создание и активацию сеанса. Сервер возвращает ServiceFault со статусом
  `0x801f0000` (BadUserAccessDenied). Правило 1000005 фиксирует ошибочный
  общий результат ответа.

На рисунке #ref(<fig:bad>, supplement: none) видны результаты скрипта
и алерты 1000006, 1000010 и 1000005. Алерт 1000001 относится к открытию
канала с политикой None в четвёртом случае. Пустой ответ в выводе скрипта
означает, что он не получил полного ответного сообщения до закрытия
соединения или истечения времени ожидания.

#figure(
  image("assets/rules_06_10_client_alerts.png", width: 100%),
  caption: [Проверка некорректных сообщений и ошибочного ответа],
) <fig:bad>

Таким образом, получены срабатывания всех десяти правил и показан
пример штатного чтения без нового алерта.
