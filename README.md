# asutp

Материалы курса «ИБ АСУ ТП» (МИФИ, 7 семестр). БДЗ: стенд OPC UA, обнаружение
атак системой обнаружения вторжений Suricata и отчёт.

```
task/                — задание БДЗ
stand/               — стенд OPC UA (этап 2)
  client/ server/    —   клиент и сервер на asyncua в Docker Compose
  capture.sh/.cmd    —   захват трафика в Wireshark
  suricata/          — Suricata 8.0.5 с модулем OPC UA (этап 3)
    patch/           —   исходники модуля разбора протокола (Rust)
    rules/           —   правила обнаружения (этап 4)
    test/            —   скрипт атаки и pcap для оффлайн-проверки
    demo.md          —   сценарий демонстрации для защиты
report/              — исходники отчёта в Typst (ГОСТ 7.32)
  report-build-guide.md — как собрать PDF
```

Подробности:

- [`stand/README.md`](stand/README.md) — запуск стенда и сценарий демонстрации этапа 2;
- [`stand/suricata/README.md`](stand/suricata/README.md) — устройство модуля OPC UA;
- [`report/report-build-guide.md`](report/report-build-guide.md) — сборка отчёта.

Собранные PDF в репозиторий не попадают (см. `.gitignore`): итоговые копии
лежат в Dropbox.
