# Демонстрация OPC UA и Suricata для итогового отчёта

Этот файл — инструкция для ручного прогона. Docker, Suricata и тестовые
скрипты его не читают. Методичка требует демонстрацию и итоговый PDF с
примерами из консоли, логов и Wireshark. Отдельный файл demo.md методичкой
не установлен. Он помогает повторить показ и собрать согласованные материалы.

Сценарий рассчитан на Windows-хост, Debian-ВМ Vagrant/VirtualBox и уже
собранные образы. Команды в блоках PowerShell выполняются на Windows,
команды sh — в Debian. Команды из блоков text с приглашением opcua>
вводятся в консоли клиента без самого приглашения.

## 1. Здесь происходит запуск стенда — уже выполнено

Подготовлено 22 ноября 2026 года. ВМ запущена, общая папка подключена,
сервер, клиент и Suricata работают. Сервер принимает подключения на 4840,
парсер зарегистрирован, все десять правил загружены без ошибок.
Проверено наличие tcpdump в контейнере Suricata.
При завершении подготовки fast.log пустой, демонстрационные OPC UA-запросы
ещё предстоит выполнить после начала захвата в Wireshark.

Старые логи сохранены в stand/suricata/logs-before-demo-20261122-140315.
Новые логи создаются в stand/suricata/logs.
Эта отметка относится к текущему запуску. Если ВМ выключена, возобновите
её через vagrant up --no-provision, затем внутри Debian из /opt/asutp-stand
выполните sudo docker compose --profile ids up -d --no-build.

Соответствие путей:

| Debian | Windows |
|---|---|
| /opt/asutp-stand | D:\labs\asutp\stand |
| /opt/asutp-stand/suricata/logs | D:\labs\asutp\stand\suricata\logs |

## 2. Открыть терминалы и вывести данные для скриншотов

Откройте четыре терминала Windows. В каждом подключитесь:

~~~powershell
Set-Location D:\Containers\Linux\debian-docker
vagrant ssh
~~~

В каждом терминале Debian перейдите в общий каталог:

~~~sh
cd /opt/asutp-stand
~~~

Терминал 1 будет консолью клиента. До начала захвата в Wireshark
используйте его для двух скриншотов подготовки.

СКРИНШОТ suricata_registered.png — регистрация парсера и загрузка десяти
правил. Выведите текущий журнал Suricata, без строк старых запусков:

~~~sh
  grep -E 'parser registered|rules successfully loaded|Engine started' suricata/logs/suricata.log
~~~

СКРИНШОТ suricata_yaml.png — enabled: yes и порт 4840:

~~~sh
sudo docker compose exec -T suricata sh -c 'grep -A 6 "^    opcua:" /etc/suricata/suricata.yaml'
~~~

Оба снимка пригодятся для раздела 3 отчёта.

В терминале 2 включите вывод сервера:

~~~sh
sudo docker compose logs -f --tail 0 opcua-server
~~~

В терминале 3 включите алерты:

~~~sh
tail -n 0 -f suricata/logs/fast.log
~~~

В терминале 4 включите подробные события:

~~~sh
tail -n 0 -f suricata/logs/eve.json
~~~

eve.json содержит по одному JSON-объекту на строку. event_type=opcua —
разобранная транзакция, alert — алерт, anomaly — ошибка формата.
Для отдельного скриншота после действия можно остановить tail через Ctrl+C
и вывести последнюю нужную транзакцию в читаемом виде:

~~~sh
grep '"event_type":"opcua"' suricata/logs/eve.json | tail -n 1 | python3 -m json.tool
~~~

Вывод может появляться с небольшой задержкой. При сопоставлении сообщений
используйте время, TCP-порты, сервис и request_id.

## 3. Подключить Wireshark на Windows через SSH

На Windows откройте Wireshark. На стартовой странице найдите SSH remote
capture (sshdump). Если интерфейса нет, запустите установщик Wireshark в
режиме изменения компонентов и включите SSH remote capture/sshdump.
Название раздела зависит от версии установщика.

Откройте настройки SSH remote capture кнопкой рядом с интерфейсом.
Заполните:

| Поле | Значение |
|---|---|
| Remote SSH server address | 127.0.0.1 |
| Remote SSH server port | 2222 |
| Remote SSH server username | vagrant |
| Path to SSH private key | C:\Users\ekate\.vagrant.d\boxes\debian-docker\0\amd64\virtualbox\vagrant_private_key |
| SSH key passphrase | пусто, если вы сами не задавали пароль ключу |
| Remote capture command selection | Other, если такой переключатель есть |
| Gain capture privilege | none, sudo уже включён в команду ниже |

При выборе ключа в диалоге Windows вставьте полный путь из таблицы в поле «Имя файла», без кавычек, и нажмите «Открыть». Если выбран фильтр расширений, переключите его на «Все файлы (*.*)» — имя ключа не имеет расширения. Можно также вставить путь прямо в поле Path to SSH private key в настройках sshdump.

В Remote capture command вставьте одну строку:

~~~sh
~~~

tcpdump уже установлен в нашем образе Suricata. Контейнер opcua-suricata
использует сетевое пространство opcua-server, поэтому eth0 здесь видит обмен
сервера и клиента. Обычный eth0 самой Debian-ВМ относится к другой сети.

Команда выполняется на Debian, а поток PCAP передаётся в Wireshark по SSH.
Флаг -U передаёт пакеты по мере появления, -s 0 сохраняет пакет целиком,
-w - направляет двоичные данные в stdout. Параметр -t для docker exec не нужен.

Документация полей и пользовательской команды:
https://www.wireshark.org/docs/man-pages/sshdump.html

Нажмите Start. Если Wireshark предлагает проверить SSH fingerprint,
сверьте его с результатом внутри Debian:

~~~sh
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
~~~

В Wireshark установите фильтр отображения:

~~~text
tcp.port == 4840
~~~

Он сохраняет в списке и TCP-обмен, и некорректные сообщения. Для просмотра
только успешно распознанных OPC UA можно временно использовать opcua.
Выберите View → Time Display Format → Time of Day. Для наших контейнеров
время установлено московское. При сравнении с eve.json учитывайте +0300.

Пока клиент не подключён, пакетов OPC UA может не быть. Пробный захват
начинайте до endpoints/connect, чтобы сохранить начало соединения.

Этот вариант SSH-захвата описан по документации Wireshark и конфигурации
контейнеров. GUI-настройку на данном Windows-хосте ещё нужно проверить.

### Если живой SSH-захват не запускается

Проверьте в отдельном терминале Debian:

~~~sh
sudo -n docker exec opcua-suricata tcpdump --version
sudo docker compose --profile ids ps
~~~

Ошибка sudo означает, что команда не выполнилась без запроса пароля.
Проверьте также параметры SSH и путь к ключу. Если после смены Wi-Fi
vagrant ssh перестал работать, проверьте подключение ВМ.

Для подготовки отчёта доступна запись PCAP в общую папку.
В дополнительном терминале Debian запустите перед клиентом:

~~~sh
sudo docker exec opcua-suricata tcpdump -U -n -s 0 -i eth0 -w /var/log/suricata/demo.pcap 'tcp port 4840'
~~~

Оставьте команду работать, выполните демонстрацию в других терминалах.
После неё нажмите Ctrl+C и откройте на Windows файл
D:\labs\asutp\stand\suricata\logs\demo.pcap в Wireshark.
Это запись того же прогона, по которому сформированы логи.
Для защиты этапа 2 методичка требует захват в реальном времени, поэтому
перед защитой проверьте именно живой вариант.

## 4. Открыть клиент и показать обнаружение сервера

В терминале 1 Debian:

~~~sh
sudo docker compose exec opcua-client python client.py
~~~

В клиенте:

~~~text
opcua> endpoints
~~~

Ожидается:

- клиент выводит GetEndpoints и конечную точку с политикой None;
- Wireshark показывает HEL → ACK → OPN, GetEndpointsRequest/Response, CLO;
- fast.log содержит SID 1000001 и 1000007;
- eve.json содержит транзакции HEL, OPN, GetEndpoints и CLO.

СКРИНШОТ rule_01.png — OPN с SecurityPolicyUri, заканчивающимся на #None,
и алерт 1000001.
СКРИНШОТ rule_07.png — GetEndpointsRequest и алерт 1000007.
Для каждого примера покажите также команду клиента. Можно сделать два
снимка с общим временем/портами и связать их подписями в отчёте.

## 5. Подключиться и показать анонимный маркер

~~~text
opcua> connect
~~~

В Wireshark найдите ActivateSessionRequest и раскройте UserIdentityToken.
Ожидается AnonymousIdentityToken. В fast.log появится SID 1000004.
В eve.json поле request.identity_token равно Anonymous.

СКРИНШОТ rule_04.png — ActivateSessionRequest с маркером и алерт 1000004.
При подключении клиент также выполняет служебные Read, TranslateBrowsePaths
и Browse. Это нужно учитывать в последующей проверке порога Browse.

## 6. Показать чтение и отсутствие алерта

~~~text
opcua> read Counter
~~~

Повторите чтение через несколько секунд. Значение увеличивается.
В Wireshark — ReadRequest/ReadResponse. В eve.json — Read, статус Good.
Новых алертов от самого чтения не ожидается.

СКРИНШОТ stand_console.png — клиент и сервер с одним и тем же прочитанным
значением. Снимайте сразу после команды, пока строки видны в обоих окнах.
СКРИНШОТ stand_wireshark.png — соответствующий ReadRequest/ReadResponse.
Для подтверждения отсутствия алерта покажите разобранную транзакцию Read
и текущий fast.log с последней более ранней записью.
СКРИНШОТ read_no_alert.png — этот отрицательный пример для раздела 4.

## 7. Показать запись и вызов метода

~~~text
opcua> write Setpoint 42.5
opcua> read Setpoint
opcua> write Enabled true
opcua> call Reset
opcua>
~~~

Первая запись в узел может сопровождаться служебным Read его DataType.

Для Write ожидается SID 1000002. Раскройте в Wireshark WriteRequest,
NodesToWrite, NodeId и значение 42.5. Read Setpoint подтверждает результат.
Для Call ожидается SID 1000003. В CallRequest видны объект Device и метод Reset.
Счётчик после вызова становится маленьким и продолжает расти.

СКРИНШОТ rule_02.png — команда записи, значение в WriteRequest, алерт 1000002.
СКРИНШОТ rule_03.png — вызов Reset, CallRequest и алерт 1000003.
Эти снимки подходят также для описания технологического процесса в разделе 2.

### Дополнительный пример отказа в записи

~~~text
opcua> write Counter 5
~~~

Ожидается BadUserAccessDenied у клиента, алерт 1000002 на попытку записи.
В данном ответе WriteResponse общий ServiceResult может быть Good,
а отказ находится в Results по отдельному узлу. Тогда SID 1000005
на этот ответ не срабатывает. В отчёте различайте эти два уровня результата.
При необходимости снимите write_denied.png с раскрытым Results.

## 8. Проверить порог частоты Browse

Оставьте сеанс открытым. Подождите минимум 12 секунд после последнего Browse,
включая автоматически отправленный при connect. Затем:

~~~text
opcua> browse
~~~

Один Browse разбирается и появляется в Wireshark/eve.json.
SID 1000008 при чистом окне счётчика не ожидается.
При необходимости снимите browse_no_alert.png.

Снова подождите минимум 12 секунд. Введите пять команд browse подряд
в пределах десяти секунд:

~~~text
opcua> browse
opcua> browse
opcua> browse
opcua> browse
opcua> browse
~~~

Должен появиться SID 1000008. Порог установлен на пять запросов с одного IP
за десять секунд, с ограничением частоты алертов.
СКРИНШОТ rule_08.png — серия BrowseRequest и алерт 1000008.
Так показывается отличие единичного просмотра от частого перечисления узлов.

## 9. Попробовать добавить узел

Откройте дополнительный терминал Debian, перейдите в /opt/asutp-stand.
Следующий блок отправляет AddNodes через установленную библиотеку asyncua:

~~~sh
sudo docker compose exec -T opcua-client python - <<'PY'
from asyncua.sync import Client
from asyncua.ua import UaStatusCodeError

with Client("opc.tcp://opcua-server:4840/") as client:
    namespace = client.get_namespace_index("urn:bdz:opcua:stand")
    try:
        client.nodes.objects.add_folder(namespace, "RulesCheckFolder")
    except UaStatusCodeError as error:
        print(f"AddNodes rejected: {error}")
PY
~~~

На текущем сервере ожидается BadUserAccessDenied. Изменение адресного
пространства требует административных прав. В fast.log ожидаются
SID 1000009 на запрос и 1000005 на общий ошибочный ответ ServiceFault.
Новый сеанс также может дать алерты 1000001 и 1000004.

СКРИНШОТ rule_09.png — AddNodesRequest, ответ ServiceFault и алерт 1000009.
Этот тест фиксирует попытку изменения структуры. Результат операции
описывается отдельно по ответу сервера.

## 10. Отправить некорректные сообщения

В дополнительном терминале Debian:

~~~sh
sudo docker compose cp suricata/test/send_bad_hello.py opcua-client:/tmp/
sudo docker compose exec -T opcua-client python /tmp/send_bad_hello.py
~~~

Скрипт последовательно выполняет четыре случая:

| Случай | Что отправлено | Ожидаемый результат |
|---|---|---|
| 1 | Hello с буферами 1024 байта | buffer_too_small, SID 1000006 |
| 2 | Корректный Hello, затем неизвестный заголовок XXXF | invalid_header в anomaly, отдельного правила на это событие нет |
| 3 | Корректный Hello, затем MSG с MessageSize=12 | invalid_message_size, SID 1000010 |
| 4 | Hello, OPN и Read без активированного сеанса | ServiceFault BadUserAccessDenied, SID 1000005 |

В случаях 2 и 3 правильный Hello нужен для первоначального распознавания
протокола. Wireshark может обозначить последующее сообщение как malformed
или показать его как TCP data. Сохраните фильтр tcp.port == 4840.
Для удобства выберите Hello нужного соединения и примените Conversation
Filter → TCP, либо используйте tcp.stream == N, где N взят у этого соединения.

Для случая 1 раскройте Hello, поля ReceiveBufferSize и SendBufferSize.
Оба равны 1024. Модуль проверяет порог 8192. Это соответствует нашему
стенду с политикой None. В модуле не учтено исключение для ECC-политик,
при которых спецификация допускает 1024 байта.

СКРИНШОТ rule_06.png — Hello с размерами 1024 и алерт 1000006.
Для случая 3 покажите байты MSGF и MessageSize=12. Минимум для MSG
в нашем парсере — 24 байта.
СКРИНШОТ rule_10.png — некорректный MSG, событие и алерт 1000010.
Для случая 4 раскройте ServiceFault и ServiceResult 0x801f0000.
СКРИНШОТ rule_05.png — запрос без сеанса, ответ и алерт 1000005.

Для читаемого вывода последней аномалии:

~~~sh
grep '"event_type":"anomaly"' suricata/logs/eve.json | tail -n 1 | python3 -m json.tool
~~~

Для вывода всех десяти алертов:

~~~sh
grep -E '\[1:10000(0[1-9]|10):1\]' suricata/logs/fast.log
~~~

Если каких-то SID нет, повторите соответствующий шаг. Наличие записи
в eve.json подтверждает, что нужный запрос действительно увидела Suricata.

## 11. Подписка для описания возможностей стенда

В основном клиенте:

~~~text
opcua> sub Counter
~~~

Подождите 3–5 секунд. В консоли появляются значения, в Wireshark —
CreateSubscription, CreateMonitoredItems и Publish. Затем:

~~~text
opcua> unsub
opcua> disconnect
opcua> quit
~~~

Последний Publish при удалении подписки иногда получает ServiceFault
BadNoSubscription и даёт SID 1000005. Это ожидаемый возможный результат
порядка завершения запросов. Для основного доказательства правила 5
используйте воспроизводимый запрос без сеанса из шага 10.
При необходимости снимите stand_subscription.png для раздела 2.

## 12. Сохранить материалы и завершить

Остановите захват кнопкой Stop в Wireshark и сохраните его через
File → Save As, например в D:\labs\asutp\stand\suricata\logs\demo.pcapng.
Если использовали запись внутри контейнера, остановите tcpdump через Ctrl+C.

Скриншоты сохраняйте в D:\labs\asutp\report\assets. Нужные доказательства
можно распределить по нескольким изображениям с понятными подписями.
Для каждого правила в отчёте укажите команду/тест, ожидаемый SID,
фактический результат и кадр из того же TCP-соединения. Состояние текущего
fast.log должно соответствовать этому прогону с SID 1000001–1000010.

Минимальный перечень иллюстраций:

| Материал | Раздел отчёта |
|---|---|
| stand_console.png, stand_wireshark.png | 2, описание стенда |
| suricata_registered.png, suricata_yaml.png | 3, модуль |
| rule_01.png — rule_10.png | 4, десять правил |
| read_no_alert.png, при необходимости browse_no_alert.png | 4, отрицательные проверки |

В Debian остановите просмотр логов через Ctrl+C, затем:

~~~sh
cd /opt/asutp-stand
sudo docker compose --profile ids stop
~~~

В PowerShell Windows:

~~~powershell
Set-Location D:\Containers\Linux\debian-docker
vagrant halt
~~~

Логи и захват сохранятся в общей папке на Windows. По завершении этой
инструкции останется перенести текст и иллюстрации в разделы 2–4 Typst,
обновить введение и заключение, установить stage = 5 и собрать итоговый PDF.
