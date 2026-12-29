---
title: "Пятая бета: mihomo 1.19.36, маски Finalmask и ядро, которое объясняет ошибки"
description: Новые протоколы Naive и Sudoku 2, маски Finalmask как в Xray, desync 0.3.1, зеркала подписок и понятные ошибки REALITY. Серверам обновиться стоит в первую очередь.
date: 2026-12-29
---

Вышел пятый бета-релиз [`v1.0.0-beta.5`](https://github.com/getmikan/Citrus/releases/tag/v1.0.0-beta.5). В нём есть исправления для входящих, поэтому серверам лучше обновиться сразу. Полный список изменений — в [журнале изменений](/Citrus/changelog/#v100-beta5).

## Новые протоколы

- **mihomo v1.19.36** ([#235](https://github.com/getmikan/Citrus/pull/235)). Вместе с синхронизациями пришли исходящий и входящий Naive и Sudoku версии 2, где у каждого пользователя свой ключ ([#225](https://github.com/getmikan/Citrus/pull/225)).
- **Пользователи Naive и Sudoku 2 меняются на ходу** ([#238](https://github.com/getmikan/Citrus/pull/238)), соединения остальных при этом не рвутся.
- **Finalmask** ([#274](https://github.com/getmikan/Citrus/pull/274)). Маски между TLS и сетью у VLESS и Trojan, с параметрами Xray. Без ключа `finalmask` ничего не меняется. Как настроить — на странице [Finalmask](/Citrus/start/finalmask/).

## Сети с DPI

- **Desync 0.3.1** ([#248](https://github.com/getmikan/Citrus/pull/248), [#252](https://github.com/getmikan/Citrus/pull/252)). `fake` на Linux и Android больше не обрывает соединения с близкими серверами: ядро замечает, что подделка дошла, и подключается ещё раз.
- **Отпечатки нынешних браузеров** ([#228](https://github.com/getmikan/Citrus/pull/228), [#245](https://github.com/getmikan/Citrus/pull/245)). `client-fingerprint-policy: compatibility` возвращает общим именам отпечатки mihomo.

## Клиентам и панелям

- **Зеркала подписок** ([#242](https://github.com/getmikan/Citrus/pull/242)): `fallback-urls`, до 8 адресов по порядку.
- **Проверка, которая скачивает данные** ([#243](https://github.com/getmikan/Citrus/pull/243)): `min-bytes` находит прокси, которые открывают соединение и замирают.
- **История неудачных соединений** ([#244](https://github.com/getmikan/Citrus/pull/244)): `GET /connections/failed`.
- **Ошибки REALITY говорят, что проверить** ([#246](https://github.com/getmikan/Citrus/pull/246)): ключ, `short-id`, имя сервера или часы.

## Память и надёжность

- TUN держит не больше 4096 UDP-сессий, лимит меняет `tun.udp-session-limit` ([#232](https://github.com/getmikan/Citrus/pull/232), [#236](https://github.com/getmikan/Citrus/pull/236)).
- Управляющий кадр WebSocket с огромной заявленной длиной больше не роняет ядро ([#218](https://github.com/getmikan/Citrus/pull/218)).
- XHTTP не теряет последние данные при закрытии соединения ([#267](https://github.com/getmikan/Citrus/pull/267)), не зависает после потерянной отправки ([#263](https://github.com/getmikan/Citrus/pull/263)) и сразу освобождает память закрытых соединений ([#270](https://github.com/getmikan/Citrus/pull/270)).
- Группа прокси быстрее уходит с мёртвого сервера и не считает отказом подключение, которое отменил сам клиент ([#268](https://github.com/getmikan/Citrus/pull/268)).
- DNS повторяет потерянный UDP-запрос через секунду ([#269](https://github.com/getmikan/Citrus/pull/269)), а смена сети сбрасывает соединения всех серверов из `nameserver-policy` ([#261](https://github.com/getmikan/Citrus/pull/261)). Часть этих исправлений взята из [Veles](https://github.com/Rerowros/veles).
- Входящие строже проверяют пакеты и адреса ([#275](https://github.com/getmikan/Citrus/pull/275)).

## Что проверить при обновлении

- `client-fingerprint: firefox`, `edge` и `ios` теперь шлют отпечатки новых браузеров.
- `geox-sha256` проверяется и при перезагрузке конфига: с неверным хэшем она завершится ошибкой.
- `public-dest` у REALITY не пускает dest на адрес самого хоста. Если dest указывает на эту же машину, уберите флаг.

Остальное — на странице [Переход с mihomo](/Citrus/migration/).

## Известные ограничения

- При задержке до сервера около 20–28 мс до 1,6% первых соединений с одним `fake` всё ещё обрываются ([desync #27](https://github.com/Nemu-x/desync/issues/27)).
- Два отчёта детектора гонок в тестах XHTTP пока не объяснены. Повреждения данных в стресс-тестах не было ([#251](https://github.com/getmikan/Citrus/pull/251)).
