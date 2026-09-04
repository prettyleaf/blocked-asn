# blocked-asn

Сборка рулсетов для Mihomo и sing-box.

## Что собирается

### `blocked-asn` — заблокированные ASN

Источник: `mihomo/rule-sets/blocked-asn.yaml` (payload из `IP-ASN,...`).
Два метода резолва ASN в префиксы:

- `--method metacubex` — пер-ASN списки из `MetaCubeX/meta-rules-dat@meta/asn`
- `--method maxmind` — анонсированные префиксы из RIPE Stat + провайдерские
  диапазоны (AWS, Oracle, DigitalOcean, Telegram, Vercel)

| Файл | Формат | Для чего |
|------|--------|----------|
| `mihomo/rule-sets/blocked-asn.mrs` | mihomo `ipcidr` | Mihomo / Nikki |
| `mihomo/rule-sets/blocked-asn.list` | плоский CIDR | диффы, отладка |
| `sing-box/rule-sets/blocked-asn.srs` | sing-box binary v2 | sing-box |
| `mihomo/rule-sets/blocked-asn-maxmind.mrs` | mihomo `ipcidr` | Mihomo / Nikki |
| `mihomo/rule-sets/blocked-asn-maxmind.list` | плоский CIDR | диффы, отладка |
| `sing-box/rule-sets/blocked-asn-maxmind.srs` | sing-box binary v2 | sing-box |

Workflow: [`build-blocked-asn-mrs.yml`](.github/workflows/build-blocked-asn-mrs.yml),
скрипт: [`scripts/build_blocked_asn_mrs.py`](scripts/build_blocked_asn_mrs.py).

### `extra` — правила, которых нет в sing-box формате

`legiz-ru/sb-rule-sets` зеркалит из папки `other/` репозитория
`legiz-ru/mihomo-rule-sets` только `torrent-clients`, поэтому для остальных
рулсетов `.srs` не существует нигде. Здесь они пересобираются из тех же
апстримов, из которых собирает legiz-ru.

| Файл | Источник | Содержимое |
|------|----------|------------|
| `extra/rule-sets/torrent-trackers.{json,srs}` | `sakib-m/Pi-hole-Torrent-Blocklist` → `all-torrent-trackers.txt` | `domain` |
| `extra/rule-sets/torrent-websites.{json,srs}` | `sakib-m/Pi-hole-Torrent-Blocklist` → `all-torrent-websites.txt` | `domain` |
| `extra/rule-sets/games-direct.{json,srs}` | `legiz-ru/mihomo-rule-sets` → `other/games-direct.yaml` | `process_name`, `process_path_regex`, `domain_suffix` |

`.json` — это sing-box source-формат (`format: "source"`), лежит рядом с `.srs`
для ревью и диффов.

Workflow: [`build-extra-rulesets.yml`](.github/workflows/build-extra-rulesets.yml),
скрипт: [`scripts/build_extra_rulesets.py`](scripts/build_extra_rulesets.py).

## Нюансы

**Версия `.srs` — 2.** Она задаётся полем `version` в source JSON, а не флагом
`sing-box rule-set compile` (флага для этого нет). Версия 2 читается sing-box
1.10+, так что бинарь для сборки можно обновлять, не ломая старые клиенты.

**`PROCESS-NAME-REGEX` не переносится один-в-один.** В sing-box нет
`process_name_regex` — есть только `process_name`, `process_path` и
`process_path_regex`. Записи из `games-direct.yaml` переписываются в
`process_path_regex` с якорем на границу компонента пути:

```
PROCESS-NAME-REGEX,(?i).*Win64-Shipping.*
  ->  "(?i)(?:^|[\\/])(?:.*Win64-Shipping.*)"
```

Ведущие инлайн-флаги (`(?i)`) выносятся в начало, чтобы действовать на весь
паттерн. Матч идёт по полному пути процесса, а не по имени, поэтому неякорные
паттерны (`Aimbeast.*`) могут срабатывать и на имя каталога.

**Домены из Pi-hole списков — точные (`domain`), не суффиксы.** Так же ведёт
себя `mihomo convert-ruleset domain text`, которым собирает legiz-ru: в этих
списках варианты вроде `www.` перечислены явно.

**Защита от битого апстрима.** У каждого рулсета в `extra` задан `min_entries`;
если апстрим отдал меньше (например, HTML ошибки вместо списка), сборка падает,
а не перезаписывает рулсет пустышкой.

## Локальный запуск

```sh
mkdir -p .tools
# mihomo — только для .mrs
curl -fsSL https://github.com/MetaCubeX/mihomo/releases/download/v1.19.24/mihomo-linux-amd64-compatible-v1.19.24.gz \
  | gunzip -c > .tools/mihomo && chmod +x .tools/mihomo
# sing-box — для .srs
curl -fsSL https://github.com/SagerNet/sing-box/releases/download/v1.14.0/sing-box-1.14.0-linux-amd64.tar.gz \
  | tar -xz -C .tools --strip-components=1 sing-box-1.14.0-linux-amd64/sing-box

python scripts/build_blocked_asn_mrs.py \
  --method metacubex \
  --source mihomo/rule-sets/blocked-asn.yaml \
  --generated-yaml scripts/dist/mihomo/rule-sets/blocked-asn-ipcidr.yaml \
  --output mihomo/rule-sets/blocked-asn.mrs \
  --output-list mihomo/rule-sets/blocked-asn.list \
  --report scripts/dist/mihomo/rule-sets/blocked-asn-report.json \
  --mihomo ./.tools/mihomo \
  --sing-box ./.tools/sing-box \
  --output-srs sing-box/rule-sets/blocked-asn.srs \
  --generated-srs-json scripts/dist/mihomo/rule-sets/blocked-asn-ipcidr.json

python scripts/build_extra_rulesets.py \
  --output-dir extra/rule-sets \
  --report-dir scripts/dist/extra \
  --sing-box ./.tools/sing-box
```

Опции `--sing-box`, `--output-srs` и `--generated-srs-json` у
`build_blocked_asn_mrs.py` работают только вместе; без них скрипт собирает
только `.mrs` и `.list`, как раньше.

`build_extra_rulesets.py --only <name>` собирает один рулсет
(`torrent-trackers`, `torrent-websites`, `games-direct`).

Отчёты о сборке пишутся в `scripts/dist/` (в git не попадают).
