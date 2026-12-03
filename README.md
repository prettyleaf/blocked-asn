# blocked-asn

IP-рулсеты для Mihomo: все сети из списка ASN, трафик к которым нужно пускать через прокси.
Список ASN ведётся вручную, а сами диапазоны собирает GitHub Actions два раза в сутки.

## Что лежит в репозитории

| Файл | Что это |
|---|---|
| `mihomo/rule-sets/blocked-asn.yaml` | **Источник.** Список ASN (`IP-ASN,<номер>`), редактируется руками |
| `mihomo/rule-sets/blocked-asn-maxmind.mrs` | Рулсет Mihomo (`behavior: ipcidr`, `format: mrs`), метод `maxmind` |
| `mihomo/rule-sets/blocked-asn-maxmind.list` | Тот же набор обычным текстом, по CIDR на строку: для диффов и отладки |
| `mihomo/rule-sets/blocked-asn.mrs` | Рулсет Mihomo, метод `metacubex` |
| `mihomo/rule-sets/blocked-asn.list` | Тот же набор текстом |
| `scripts/build_blocked_asn_mrs.py` | Скрипт сборки |
| `.github/workflows/build-blocked-asn-mrs.yml` | Workflow сборки |

`.mrs` и `.list` генерируются автоматически, руками их не правят.

## Чем отличаются два набора

Оба собираются из одного `blocked-asn.yaml`, но берут префиксы из разных источников.

### `blocked-asn-maxmind.*` (основной, используется в шаблонах подписок)

1. Для каждого ASN берутся **анонсированные в BGP префиксы** из [RIPEstat `announced-prefixes`](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes).
2. Для некоторых провайдеров добавляются их официальные списки диапазонов. Список провайдера подтягивается, если его ASN есть в `blocked-asn.yaml`:

   | Провайдер | Какие ASN включают | Источник |
   |---|---|---|
   | AWS | 16509 | `https://ip-ranges.amazonaws.com/ip-ranges.json` |
   | Oracle Cloud | 31898, 6142, 20054, 54253 | `https://docs.oracle.com/iaas/tools/public_ip_ranges.json` |
   | DigitalOcean | 14061 | geofeed `https://digitalocean.com/geo/google.csv` |
   | Telegram | 62041, 62014, 211157, 44907, 59930 | статичные префиксы `5.28.192.0/18`, `109.239.140.0/24`, `2a0a:f280::/32` |
   | Vercel | (по ASN не включается, добавляется флагом `--include-provider vercel`) | NetworksDB API, org `vercel-inc`; нужен секрет `NETWORKSDB_API_KEY`, без него шаг пропускается |

3. Всё объединяется, пересекающиеся сети схлопываются, и `mihomo convert-ruleset` собирает `.mrs`.

Несмотря на название, база MaxMind здесь **не скачивается** и не читается. В скрипте этот метод назван «MaxMind-compatible». Подход с провайдерскими списками взят из [123jjck/cdn-ip-ranges](https://github.com/123jjck/cdn-ip-ranges).

### `blocked-asn.*` (альтернативный)

Для каждого ASN скачивается готовый список `AS<номер>.list` из [MetaCubeX/meta-rules-dat, ветка `meta`, папка `asn/`](https://github.com/MetaCubeX/meta-rules-dat/tree/meta/asn). Если для ASN такого файла нет, он пропускается (в логе сборки: `Skipped N ASNs missing in MetaCubeX`). Провайдерские списки здесь не подмешиваются.

### Разница на практике

| | `maxmind` | `metacubex` |
|---|---|---|
| Источник | RIPEstat (BGP) и провайдерские списки | готовые списки MetaCubeX |
| Свежесть | на момент сборки | как часто обновляется MetaCubeX |
| Размер на 03.12.2026 | 28 531 IPv4 и 8 426 IPv6 сетей, `.mrs` ≈ 177 КБ | 46 482 IPv4 и 11 812 IPv6 сетей, `.mrs` ≈ 215 КБ |

Наборы покрывают разные адреса. Если какой-то IP не попадает в правило, проверьте `.list` нужного набора.

## Как обновляется

Workflow [`build-blocked-asn-mrs.yml`](.github/workflows/build-blocked-asn-mrs.yml) запускается:

- по расписанию: `17 0,12 * * *` (00:17 и 12:17 UTC);
- при push, который меняет `blocked-asn.yaml`, скрипт или workflow;
- вручную (`workflow_dispatch`).

Он собирает оба набора с помощью Mihomo `v1.19.24` (`convert-ruleset`) и коммитит `.mrs` и `.list` от `github-actions[bot]`, только если что-то изменилось. Отчёты сборки (сколько префиксов дал каждый ASN) сохраняются в артефакте `blocked-asn-mihomo-rulesets` на 30 дней.

## Как добавить ASN

Добавьте строку в `mihomo/rule-sets/blocked-asn.yaml`, при желании с комментарием:

```yaml
  - IP-ASN,12345 # зачем добавлен
```

После push workflow пересоберёт рулсеты сам. Проверить, к какой ASN относится IP: `https://bgp.tools/prefix/<IP>` или RIPEstat `prefix-overview`. Учтите, что один префикс иногда анонсируют несколько ASN.

## Подключение в Mihomo

```yaml
rule-providers:
  blocked-asn:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://raw.githubusercontent.com/prettyleaf/blocked-asn/main/mihomo/rule-sets/blocked-asn-maxmind.mrs
    path: ./rule-sets/blocked-asn.mrs
    interval: 21600

rules:
  - RULE-SET,blocked-asn,Proxy
```

## Локальная сборка

```sh
mkdir -p .tools
curl -fsSL https://github.com/MetaCubeX/mihomo/releases/download/v1.19.24/mihomo-linux-amd64-compatible-v1.19.24.gz \
  | gunzip -c > .tools/mihomo && chmod +x .tools/mihomo

python scripts/build_blocked_asn_mrs.py \
  --method maxmind \
  --source mihomo/rule-sets/blocked-asn.yaml \
  --generated-yaml scripts/dist/mihomo/rule-sets/blocked-asn-maxmind-ipcidr.yaml \
  --output mihomo/rule-sets/blocked-asn-maxmind.mrs \
  --output-list mihomo/rule-sets/blocked-asn-maxmind.list \
  --report scripts/dist/mihomo/rule-sets/blocked-asn-maxmind-report.json \
  --mihomo ./.tools/mihomo
```

Для набора MetaCubeX укажите `--method metacubex` и пути `blocked-asn.*`. Полезные флаги: `--fail-on-missing` (сборка падает, если какой-то ASN не дал ни одного префикса) и `--disable-provider-enrichment` (только RIPEstat). `scripts/dist/` в git не попадает.

## Какие ASN в списке

Сейчас в списке **418 ASN**. Владельцы указаны по [RIPE asnames](https://ftp.ripe.net/ripe/asnames/asn.txt) на 03.12.2026. Основные группы:

- **Google:** 15169 (Google), 43515 (YouTube), 396982 (Google Cloud)
- **Amazon:** 16509 (AWS), 8987 (AWS GovCloud)
- **Microsoft и GitHub:** 8075, 36459
- **Meta:** 32934
- **Apple:** 714, 6185
- **Oracle:** 31898, 6142, 1219, 14544, 20054, 54253
- **Cloudflare:** 13335, 209242 (Spectrum)
- **CDN:** Akamai и Linode (16625, 20940, 33905, 36183, 63949), Fastly 54113, CDN77/Datacamp (60068, 212238), BunnyCDN 200325, G-Core (199524, 202422)
- **Telegram:** 44907, 59930, 62014, 62041, 211157
- **Крупные хостеры:** Hetzner (24940, 212317, 213230), OVH 16276, DigitalOcean 14061, Vultr 20473, Contabo (40021, 51167, 141995), Scaleway (12876, 29447), Leaseweb (32613, 134351, 136988), M247 9009, UpCloud (25697, 202053)
- **Транзит:** Cogent 174, RETN 9002
- **Отдельные сервисы:** Proton 62371, DeepL 60550, Notion 33191, Roblox 22697, Jagex 44521, Bungie 394073, Demonware 60229, Rumble 399647, Railway 400940, Wasabi 395717, ESET 50881, Fortinet 40934, Qrator 209671, BytePlus 150436
- Остальное: сотни мелких хостеров, VPS-провайдеров и операторов разных стран. Больше всего их в США (138), Великобритании (31), Канаде (19) и Гонконге (18).

<details>
<summary>Полный список (418)</summary>

| ASN | Владелец (RIPE asnames) | Страна | Комментарий |
|---|---|---|---|
| [AS34](https://bgp.tools/as/34) | UDELNET - University of Delaware | US |  |
| [AS174](https://bgp.tools/as/174) | COGENT-174 - Cogent Communications, LLC | US |  |
| [AS714](https://bgp.tools/as/714) | APPLE-ENGINEERING - Apple Inc. | US |  |
| [AS852](https://bgp.tools/as/852) | ASN852 - TELUS Communications Inc. | CA |  |
| [AS906](https://bgp.tools/as/906) | DMIT - DMIT Cloud Services | US |  |
| [AS917](https://bgp.tools/as/917) | MISAKA - Misaka Network, Inc. | US |  |
| [AS979](https://bgp.tools/as/979) | NETLAB-SDN - NetLab Global | US |  |
| [AS984](https://bgp.tools/as/984) | OWS-NETWORK - OCTOPUS WEB SOLUTION INC | US |  |
| [AS1100](https://bgp.tools/as/1100) | NUDAY - Nuday Networks Inc. | CA |  |
| [AS1219](https://bgp.tools/as/1219) | NCUBE-OREGON-AS - Oracle Corporation | US |  |
| [AS1267](https://bgp.tools/as/1267) | ASN-WINDTRE WIND TRE S.P.A. | IT |  |
| [AS1273](https://bgp.tools/as/1273) | CW - IDDQD-AS | EU |  |
| [AS1680](https://bgp.tools/as/1680) | NV-ASN - Cellcom Fixed Line Communication L.P | IL |  |
| [AS2860](https://bgp.tools/as/2860) | NOS_COMUNICACOES NOS COMUNICACOES, S.A. | PT |  |
| [AS3292](https://bgp.tools/as/3292) | TDC TDC Holding A/S | DK |  |
| [AS4618](https://bgp.tools/as/4618) | INET-TH-AS - Internet Thailand Company Limited | TH |  |
| [AS4657](https://bgp.tools/as/4657) | STARHUB-INTERNET - StarHub Ltd | SG |  |
| [AS4761](https://bgp.tools/as/4761) | INDOSAT-INP-AP - INDOSAT Internet Network Provider | ID |  |
| [AS4804](https://bgp.tools/as/4804) | MPX-AS - Microplex PTY LTD | AU |  |
| [AS5089](https://bgp.tools/as/5089) | NTL Virgin Media Limited | GB |  |
| [AS6057](https://bgp.tools/as/6057) | AS6057 - Administracion Nacional de Telecomunicaciones | UY |  |
| [AS6142](https://bgp.tools/as/6142) | SUN-JAVA - Oracle Corporation | US |  |
| [AS6185](https://bgp.tools/as/6185) | APPLE-AUSTIN - Apple Inc. | US |  |
| [AS6220](https://bgp.tools/as/6220) | AS6220 - inContact Inc. | US |  |
| [AS7303](https://bgp.tools/as/7303) | AS7303 - Telecom Argentina S.A. | AR |  |
| [AS7713](https://bgp.tools/as/7713) | telkomnet-as-ap - PT Telekomunikasi Indonesia | ID |  |
| [AS8075](https://bgp.tools/as/8075) | MICROSOFT-CORP-MSN-AS-BLOCK - Microsoft Corporation | US |  |
| [AS8100](https://bgp.tools/as/8100) | SPLICE-AS-AP - Splice Internet Pty Ltd | AU |  |
| [AS8551](https://bgp.tools/as/8551) | BEZEQ-INTERNATIONAL-AS Bezeq International Ltd. | IL |  |
| [AS8708](https://bgp.tools/as/8708) | DIGI-RO DIGI ROMANIA S.A. | RO |  |
| [AS8796](https://bgp.tools/as/8796) | FD-298-8796 - FASTNET DATA INC | US |  |
| [AS8849](https://bgp.tools/as/8849) | MELBICOM-EU-AS Melbikomas UAB | LT |  |
| [AS8943](https://bgp.tools/as/8943) | JUMP Jump Networks Ltd | GB |  |
| [AS8987](https://bgp.tools/as/8987) | GOVCLOUD - Amazon | US |  |
| [AS9002](https://bgp.tools/as/9002) | RETN-AS RETN Limited | GB |  |
| [AS9009](https://bgp.tools/as/9009) | M247 M247 Europe SRL | RO |  |
| [AS9121](https://bgp.tools/as/9121) | TTNet Turk Telekomunikasyon Anonim Sirketi | TR |  |
| [AS9186](https://bgp.tools/as/9186) | ONI ONITELECOM - INFOCOMUNICACOES, S.A. | PT |  |
| [AS9246](https://bgp.tools/as/9246) | GTA-AP - Teleguam Holdings, LLC | GU |  |
| [AS9260](https://bgp.tools/as/9260) | MULTINET-AS-AP - Multinet Pakistan Pvt. Ltd. | PK |  |
| [AS9294](https://bgp.tools/as/9294) | GNETINC-AS-AP - GNET INC. | US |  |
| [AS9299](https://bgp.tools/as/9299) | IPG-AS-AP - Philippine Long Distance Telephone Company | PH |  |
| [AS9457](https://bgp.tools/as/9457) | DREAMX-AS-KR - DREAMLINE CO. | KR |  |
| [AS9498](https://bgp.tools/as/9498) | BBIL-AP - BHARTI Airtel Ltd. | IN |  |
| [AS9829](https://bgp.tools/as/9829) | BSNL-NIB - National Internet Backbone | IN |  |
| [AS9924](https://bgp.tools/as/9924) | TFN-TW - Taiwan Fixed Network, Telco and Network Service Provider. | TW |  |
| [AS10099](https://bgp.tools/as/10099) | UNICOM-Global - China Unicom Global | HK |  |
| [AS10361](https://bgp.tools/as/10361) | BLOOMBERG-NET - Bloomberg, LP | US |  |
| [AS10929](https://bgp.tools/as/10929) | ESTRUXTURE-QC-10929 - eStruxture Data Centers Inc. | CA |  |
| [AS11432](https://bgp.tools/as/11432) | AS11432 - Telium Telecomunicacoes Ltda | BR |  |
| [AS11572](https://bgp.tools/as/11572) | SS-ATL - PhoenixNAP LLC | US |  |
| [AS11775](https://bgp.tools/as/11775) | CLOUGIX-11775 - Semina Tempus, LLC | US |  |
| [AS12083](https://bgp.tools/as/12083) | WOW-INTERNET - WideOpenWest Finance LLC | US |  |
| [AS12217](https://bgp.tools/as/12217) | UPS - UNITED PARCEL SERVICE | US |  |
| [AS12400](https://bgp.tools/as/12400) | PARTNER-AS Partner Communications Ltd. | IL |  |
| [AS12876](https://bgp.tools/as/12876) | AS12876 Scaleway SAS | FR |  |
| [AS13030](https://bgp.tools/as/13030) | INIT7 Init7 (Switzerland) Ltd. | CH |  |
| [AS13335](https://bgp.tools/as/13335) | CLOUDFLARENET - Cloudflare, Inc. | US |  |
| [AS13692](https://bgp.tools/as/13692) | DFN-ASN-1 - Douglas FastNet | US |  |
| [AS13693](https://bgp.tools/as/13693) | NTS-ONLINE - Vexus Fiber | US |  |
| [AS13727](https://bgp.tools/as/13727) | ND-CA-ASN - NEXT DIMENSION INC | CA |  |
| [AS14061](https://bgp.tools/as/14061) | DIGITALOCEAN-ASN - DigitalOcean, LLC | US |  |
| [AS14237](https://bgp.tools/as/14237) | BEAMSPEED1 - Beamspeed LLC | US |  |
| [AS14544](https://bgp.tools/as/14544) | RETEK - Oracle Corporation | US |  |
| [AS14627](https://bgp.tools/as/14627) | NOIP-VITAL - Vitalwerks Internet Solutions, LLC | US |  |
| [AS14670](https://bgp.tools/as/14670) | WHG-USE1 WHG Hosting Services Ltd | GB |  |
| [AS15083](https://bgp.tools/as/15083) | INFOLINK-MIA-US - Infolink Global Corporation | US |  |
| [AS15169](https://bgp.tools/as/15169) | GOOGLE - Google LLC | US |  |
| [AS15224](https://bgp.tools/as/15224) | OMNITURE - Adobe Inc. | US |  |
| [AS15626](https://bgp.tools/as/15626) | ITL-UA ROUTE 95 LLC | US |  |
| [AS15897](https://bgp.tools/as/15897) | VodafoneTurkey Vodafone Telekomunikasyon A.S. | TR |  |
| [AS16276](https://bgp.tools/as/16276) | OVH OVH SAS | FR |  |
| [AS16391](https://bgp.tools/as/16391) | CELITO-1 - Celito Communications, LLC | US |  |
| [AS16509](https://bgp.tools/as/16509) | AMAZON-02 - Amazon.com, Inc. | US |  |
| [AS16625](https://bgp.tools/as/16625) | AKAMAI-AS - Akamai Technologies, Inc. | US |  |
| [AS16802](https://bgp.tools/as/16802) | AS16802 - Independent Electricity System Operator | CA |  |
| [AS17054](https://bgp.tools/as/17054) | EXPEDIENT - Expedient | US |  |
| [AS17426](https://bgp.tools/as/17426) | PRIMENET-AS-AP - Primesoftex Ltd | IN |  |
| [AS17452](https://bgp.tools/as/17452) | BITSTOP-AS-AP - Bitstop Inc | PH |  |
| [AS18229](https://bgp.tools/as/18229) | CTRLS-AS-IN - CtrlS | IN |  |
| [AS18747](https://bgp.tools/as/18747) | IFX18747 - IFX Corporation | US |  |
| [AS18779](https://bgp.tools/as/18779) | EGIHOSTING - EGIHosting | US |  |
| [AS18978](https://bgp.tools/as/18978) | ENZUINC-US - Enzu Inc | US |  |
| [AS19224](https://bgp.tools/as/19224) | QSGIT - Quantum Services Group, LLC. | US |  |
| [AS19624](https://bgp.tools/as/19624) | SERVERROOM - Data Room, Inc | US |  |
| [AS19969](https://bgp.tools/as/19969) | JOESDATACENTER - CyberCloud Professionals LLC | US |  |
| [AS20054](https://bgp.tools/as/20054) | AS13832 - Oracle Corporation | US |  |
| [AS20326](https://bgp.tools/as/20326) | TERASWITCH - TeraSwitch Networks Inc. | US |  |
| [AS20473](https://bgp.tools/as/20473) | AS-VULTR - The Constant Company, LLC | US |  |
| [AS20853](https://bgp.tools/as/20853) | ETOP-AS eTOP sp. z o.o. | PL |  |
| [AS20860](https://bgp.tools/as/20860) | IOMART-AS IOMART CLOUD SERVICES LIMITED | GB |  |
| [AS20915](https://bgp.tools/as/20915) | HUNDRED-PERCENT-IT CYBERHIVE LTD | GB |  |
| [AS20940](https://bgp.tools/as/20940) | AKAMAI-ASN1 Akamai International B.V. | NL |  |
| [AS21130](https://bgp.tools/as/21130) | IOMART-IE IOMART CLOUD SERVICES LIMITED | GB |  |
| [AS21581](https://bgp.tools/as/21581) | M5HOSTING - M5 Computer Security | US |  |
| [AS21785](https://bgp.tools/as/21785) | REDHAT-3 - Red Hat, Inc. | US |  |
| [AS21859](https://bgp.tools/as/21859) | ZEN-ECN - Zenlayer Inc | US |  |
| [AS22652](https://bgp.tools/as/22652) | FIBRENOIRE-INTERNET - Videotron Ltee | CA |  |
| [AS22697](https://bgp.tools/as/22697) | ROBLOX-PRODUCTION - Roblox | US |  |
| [AS22890](https://bgp.tools/as/22890) | NCC-OMAHA - Nebraska Colocation Centers, LLC | US |  |
| [AS23028](https://bgp.tools/as/23028) | TEAM-CYMRU - Team Cymru Inc. | US |  |
| [AS23352](https://bgp.tools/as/23352) | SERVERCENTRAL - DEFT.COM | US |  |
| [AS23471](https://bgp.tools/as/23471) | ITED-23471 - ited Solutions | CA |  |
| [AS23693](https://bgp.tools/as/23693) | TELKOMSEL-ASN-ID - PT. Telekomunikasi Selular | ID |  |
| [AS24940](https://bgp.tools/as/24940) | HETZNER-AS Hetzner Online GmbH | DE |  |
| [AS24994](https://bgp.tools/as/24994) | GENESYS-AS genesys informatica srl | IT |  |
| [AS25697](https://bgp.tools/as/25697) | UPCLOUDUSA - UpCloud USA Inc | US |  |
| [AS25829](https://bgp.tools/as/25829) | SMITHSONIAN - Smithsonian Institution | US |  |
| [AS26068](https://bgp.tools/as/26068) | ONSH-NET-CHGO-BLK01 - OnShore, Inc. | US |  |
| [AS26832](https://bgp.tools/as/26832) | RICAWEBSERVICES - Rica Web Services | CA |  |
| [AS27257](https://bgp.tools/as/27257) | WEBAIR-INTERNET - Webair Internet Development Company Inc. | US |  |
| [AS27284](https://bgp.tools/as/27284) | FOURPLEX-ASN - Fourplex Telecom LLC | US |  |
| [AS27458](https://bgp.tools/as/27458) | FLN-111-IN - Fast Lane Internet | US |  |
| [AS28323](https://bgp.tools/as/28323) | AS28323 - AYKO TECNOLOGIA LTDA | BR |  |
| [AS29447](https://bgp.tools/as/29447) | TIF-AS Scaleway SAS | FR |  |
| [AS29838](https://bgp.tools/as/29838) | AMC - Atlantic Metro Communications II, Inc. | US |  |
| [AS29863](https://bgp.tools/as/29863) | DATABANK-LATISYS - Latisys-Denver, LLC | US |  |
| [AS29873](https://bgp.tools/as/29873) | BIZLAND-SD - Newfold Digital, Inc. | US |  |
| [AS30320](https://bgp.tools/as/30320) | KMACAL - Kia America, Inc. | US |  |
| [AS30938](https://bgp.tools/as/30938) | abstation ahbr company limited | GB |  |
| [AS31727](https://bgp.tools/as/31727) | NODE4-AS Node4 Limited | GB |  |
| [AS31898](https://bgp.tools/as/31898) | ORACLE-BMC-31898 - Oracle Corporation | US |  |
| [AS32132](https://bgp.tools/as/32132) | AS-FOCNL-01 - Fiber Optic Cable Network LLC | US |  |
| [AS32149](https://bgp.tools/as/32149) | WEBTEAM - WEBTEAM, INC | US |  |
| [AS32181](https://bgp.tools/as/32181) | ASN-GIGENET - GigeNET | US |  |
| [AS32489](https://bgp.tools/as/32489) | AMANAHA-NEW - Amanah Tech Inc. | CA |  |
| [AS32552](https://bgp.tools/as/32552) | CLB-ASN - Helmsco, Inc. | US |  |
| [AS32613](https://bgp.tools/as/32613) | IWEB-AS - Leaseweb Canada Inc. | CA |  |
| [AS32810](https://bgp.tools/as/32810) | ITCE-888-01 - IT Colo Exchange | US |  |
| [AS32934](https://bgp.tools/as/32934) | FACEBOOK - Facebook, Inc. | US |  |
| [AS33028](https://bgp.tools/as/33028) | AS33028 - VEXXHOST, Inc. | CA |  |
| [AS33191](https://bgp.tools/as/33191) | NOTION-WEB - Notion Labs, Inc. | US |  |
| [AS33198](https://bgp.tools/as/33198) | AS33198-SWITCHLV - Qualcomm, Inc. | US |  |
| [AS33333](https://bgp.tools/as/33333) | OBJX - objx.net, LLC | US |  |
| [AS33442](https://bgp.tools/as/33442) | ZEBRA-TECHNOLOGIES-BGP-AS-NUMBER - Zebra Technologies Corporation | US |  |
| [AS33905](https://bgp.tools/as/33905) | AKAMAI-AMS Akamai International B.V. | NL |  |
| [AS34927](https://bgp.tools/as/34927) | iFog-GmbH iFog GmbH | CH |  |
| [AS34970](https://bgp.tools/as/34970) | DIATEM Diatem SAS | FR |  |
| [AS35251](https://bgp.tools/as/35251) | ANTI-DDOS - NetLab Global | US |  |
| [AS35699](https://bgp.tools/as/35699) | ADAMOEU-AS Adamo Telecom Iberia S.A. | ES |  |
| [AS35758](https://bgp.tools/as/35758) | HQSERV_NETWORKS Rachamim Aviel Twito | IL |  |
| [AS35916](https://bgp.tools/as/35916) | MULTA-ASN1 - MULTACOM CORPORATION | US |  |
| [AS36183](https://bgp.tools/as/36183) | AKAMAI-AS - Akamai Technologies, Inc. | US |  |
| [AS36323](https://bgp.tools/as/36323) | EZRI-36323 - Ezri Inc | US |  |
| [AS36352](https://bgp.tools/as/36352) | AS-COLOCROSSING - HostPapa | US |  |
| [AS36459](https://bgp.tools/as/36459) | GITHUB - GitHub, Inc. | US |  |
| [AS36666](https://bgp.tools/as/36666) | GTCOMM - GloboTech Communications | CA |  |
| [AS37517](https://bgp.tools/as/37517) | CABO VERDE TELECOM, S.A - CABO VERDE TELECOM, S.A | CV |  |
| [AS37552](https://bgp.tools/as/37552) | Comium Gambia Ltd. - Comium Gambia Ltd. | GM |  |
| [AS38001](https://bgp.tools/as/38001) | NEWMEDIAEXPRESS-AS-AP - NewMedia Express Pte Ltd | SG |  |
| [AS38008](https://bgp.tools/as/38008) | APERTURE-AS-AP - Aperture Science Limited | HK |  |
| [AS39351](https://bgp.tools/as/39351) | ESAB-AS 31173 Services AB | SE |  |
| [AS40021](https://bgp.tools/as/40021) | CONTABO-40021 - Contabo Inc. | US |  |
| [AS40029](https://bgp.tools/as/40029) | NOVUS-3 - Novus Entertainment Inc. | CA |  |
| [AS40934](https://bgp.tools/as/40934) | FORTINET - Fortinet Inc. | US |  |
| [AS41378](https://bgp.tools/as/41378) | KirinoNET Kirino LLC | US |  |
| [AS41480](https://bgp.tools/as/41480) | SYSTEMEC-AS Systemec BV | NL |  |
| [AS42649](https://bgp.tools/as/42649) | bbn Baffin Bay Networks AB | SE |  |
| [AS42708](https://bgp.tools/as/42708) | GLESYS Glesys Sweden AB | SE |  |
| [AS42831](https://bgp.tools/as/42831) | UKSERVERS-AS UK Dedicated Servers Limited | GB |  |
| [AS43160](https://bgp.tools/as/43160) | ES-TEMPLUS-SPAIN TEMPLUS SPAIN SL | ES |  |
| [AS43376](https://bgp.tools/as/43376) | DOTRO DOTRO TELECOM SRL | RO |  |
| [AS43515](https://bgp.tools/as/43515) | YOUTUBE Google Ireland Limited | IE |  |
| [AS43653](https://bgp.tools/as/43653) | PEGONET-AS PEGO Slovakia, s.r.o. | SK |  |
| [AS44521](https://bgp.tools/as/44521) | Jagex-as Jagex Limited | GB |  |
| [AS44907](https://bgp.tools/as/44907) | Telegram_Messenger_CDN Telegram Messenger Inc | VG |  |
| [AS44932](https://bgp.tools/as/44932) | SABAIDEA Fannavaran-e Idea Pardaz-e Saba PJSC | IR |  |
| [AS45758](https://bgp.tools/as/45758) | TTBP-AS-AP - Triple T Broadband Public Company Limited | TH |  |
| [AS46185](https://bgp.tools/as/46185) | MAXSIP - Maxsip Telecom Corp | US |  |
| [AS46188](https://bgp.tools/as/46188) | CCMAINE - Cornerstone Communications, LLC | US |  |
| [AS46261](https://bgp.tools/as/46261) | QUICKPACKET - QuickPacket, LLC | US |  |
| [AS46484](https://bgp.tools/as/46484) | TRELLIXANY - Trellix | US |  |
| [AS46632](https://bgp.tools/as/46632) | SOUTHWEST-ARKANSAS-TELEPHONE-COOPERATIVE - Southwest Arkansas Telephone Cooperative | US |  |
| [AS46979](https://bgp.tools/as/46979) | MCTC-INTERNET - Madison County Telephone Company | US |  |
| [AS48678](https://bgp.tools/as/48678) | TR-PENTECH-AS Pentech Bilisim Teknolojileri Sanayi Ve Ticaret Limited Sirketi | TR |  |
| [AS49791](https://bgp.tools/as/49791) | AS-3HCLOUD Newserverlife LLC | US |  |
| [AS50520](https://bgp.tools/as/50520) | hostmein-grix HOSTMEIN IKE | GR |  |
| [AS50881](https://bgp.tools/as/50881) | ESET-AS ESET, spol. s r.o. | SK |  |
| [AS51167](https://bgp.tools/as/51167) | CONTABO Contabo GmbH | DE |  |
| [AS51758](https://bgp.tools/as/51758) | Procolix ProcoliX B.V. | NL |  |
| [AS51577](https://bgp.tools/as/51577) | STYRIA_AS Styria IT Solutions d.o.o. | HR |  |
| [AS51765](https://bgp.tools/as/51765) | CREANOVA-AS Oy Crea Nova Hosting Solution Ltd | FI |  |
| [AS51791](https://bgp.tools/as/51791) | Ventures-DC Crestu Teknoloji Dijital Hizmetler Limited Sirketi | TR |  |
| [AS51847](https://bgp.tools/as/51847) | NEAROUTE Nearoute Limited | HK |  |
| [AS51964](https://bgp.tools/as/51964) | ORANGE-BUSINESS-SERVICES-IPSN-ASN ORANGE BUSINESS SERVICES U.S. Inc. | US |  |
| [AS53107](https://bgp.tools/as/53107) | AS53107 - EVEO S.A. | BR |  |
| [AS53356](https://bgp.tools/as/53356) | FREE RANGE CLOUD - Free Range Cloud Hosting Inc. | CA |  |
| [AS53667](https://bgp.tools/as/53667) | PONYNET - FranTech Solutions | US |  |
| [AS53755](https://bgp.tools/as/53755) | IOFLOOD - Input Output Flood LLC | US | 18+ |
| [AS54113](https://bgp.tools/as/54113) | FASTLY - Fastly, Inc. | US |  |
| [AS54253](https://bgp.tools/as/54253) | ORCL-CHICAGO-PP - Oracle Corporation | US |  |
| [AS54600](https://bgp.tools/as/54600) | PEG-SV - PEG TECH INC | US |  |
| [AS55170](https://bgp.tools/as/55170) | LAYER2 - Layer 2 Networks, Inc. | US |  |
| [AS55688](https://bgp.tools/as/55688) | BEON-AS-ID - PT. Beon Intermedia | ID |  |
| [AS55701](https://bgp.tools/as/55701) | ASNET-AS-ID - PT. Usaha Adisanggoro | ID |  |
| [AS55836](https://bgp.tools/as/55836) | RELIANCEJIO-IN - Reliance Jio Infocomm Limited | IN |  |
| [AS55960](https://bgp.tools/as/55960) | BJ-GUANGHUAN-AP - Beijing Guanghuan Xinwang Digital | CN |  |
| [AS56106](https://bgp.tools/as/56106) | ZONENETWORKS-AU - ZONENETWORKS.COM.AU - Hosting Provider AUSTRALIA | AU |  |
| [AS56630](https://bgp.tools/as/56630) | MELBICOM-EU-AS Melbikomas UAB | LT |  |
| [AS58061](https://bgp.tools/as/58061) | SCALAXY-AS Scalaxy B.V. | LV |  |
| [AS58854](https://bgp.tools/as/58854) | kaopy - Kaopu Cloud | CN |  |
| [AS59134](https://bgp.tools/as/59134) | IDNIC-DATACOMM-AS-ID - PT. Datacomm Diangraha | ID |  |
| [AS59538](https://bgp.tools/as/59538) | _не найден в RIPE asnames_ | — |  |
| [AS59930](https://bgp.tools/as/59930) | Telegram_Messenger Telegram Messenger Inc | VG |  |
| [AS59943](https://bgp.tools/as/59943) | LEVEL27-AS Level 27 BVBA | BE |  |
| [AS60064](https://bgp.tools/as/60064) | HOSTPALACE HOSTPALACE DATACENTERS LTD | GB |  |
| [AS60068](https://bgp.tools/as/60068) | CDN77 Datacamp Limited | GB |  |
| [AS60117](https://bgp.tools/as/60117) | HS Host Sailor Ltd | AE |  |
| [AS60229](https://bgp.tools/as/60229) | DEMONWARE Demonware Limited | IE |  |
| [AS60550](https://bgp.tools/as/60550) | DeepL DeepL SE | DE |  |
| [AS60602](https://bgp.tools/as/60602) | INOVARE-AS Inovare-Prim SRL | MD |  |
| [AS60800](https://bgp.tools/as/60800) | NHL-AS1 Netwise Hosting Ltd | GB |  |
| [AS61112](https://bgp.tools/as/61112) | AkileCloud AKILE LTD | GB |  |
| [AS61429](https://bgp.tools/as/61429) | AS-CASTOR Castor Marine B.V. | NL |  |
| [AS61866](https://bgp.tools/as/61866) | AS61866 - INTELBRAS S.A. INDUSTRIA DE TELECOMUNICACAO ELETRO | BR |  |
| [AS62014](https://bgp.tools/as/62014) | Telegram Telegram Messenger Inc | VG |  |
| [AS62041](https://bgp.tools/as/62041) | Telegram Telegram Messenger Inc | VG |  |
| [AS62240](https://bgp.tools/as/62240) | Clouvider Clouvider Limited | GB |  |
| [AS62371](https://bgp.tools/as/62371) | PROTON Proton AG | CH |  |
| [AS62563](https://bgp.tools/as/62563) | AS-GLOBALTELEHOST - GLOBALTELEHOST Corp. | CA |  |
| [AS63023](https://bgp.tools/as/63023) | AS-GLOBALTELEHOST - GTHost | US |  |
| [AS63593](https://bgp.tools/as/63593) | OPPO - HeyTap PTE.LTD. | CN |  |
| [AS63949](https://bgp.tools/as/63949) | AKAMAI-LINODE-AP - Akamai Connected Cloud | SG |  |
| [AS63981](https://bgp.tools/as/63981) | NTDKL-HK - 43/F, AIA Tower, 183 Electric Road, North Point, Hong Kong | HK |  |
| [AS64123](https://bgp.tools/as/64123) | AS64123 - DODOLINK INTERNACIONAL SRL | AR |  |
| [AS64249](https://bgp.tools/as/64249) | ENDOFFICE - Charles River Operation | US |  |
| [AS132139](https://bgp.tools/as/132139) | VECLOUD1-AS-AP - VECLOUD LIMITED | HK |  |
| [AS134286](https://bgp.tools/as/134286) | NETFORCHOICE-AS - Net for Choice | IN |  |
| [AS134303](https://bgp.tools/as/134303) | ZEACLOUD-AS-IN - ZEACLOUD SERVICES PRIVATE LIMITED | IN |  |
| [AS134351](https://bgp.tools/as/134351) | LEASEWEB-AS-AP - Leaseweb Japan K.K. | JP |  |
| [AS135069](https://bgp.tools/as/135069) | FEENIX-AS-AP - Feenix Communications Limited | NZ |  |
| [AS135600](https://bgp.tools/as/135600) | WHIZCOMMS-AS-AP - Whiz Communications Pte Ltd | SG |  |
| [AS135629](https://bgp.tools/as/135629) | WESTCLOUDDATA - Ningxia West Cloud Data Technology Co.Ltd. | CN |  |
| [AS136491](https://bgp.tools/as/136491) | TDPT-AS-HK - TIDALPORT INTERNATIONAL LIMITED | HK |  |
| [AS136744](https://bgp.tools/as/136744) | DPTL-AS-AP - DREAM POWER TECHNOLOGY LIMITED | HK |  |
| [AS136897](https://bgp.tools/as/136897) | ENJOYVC-AS-AP - Enjoyvc Cloud Group Limited. | HK |  |
| [AS136988](https://bgp.tools/as/136988) | LEASEWEB-AS-AP - LEASEWEB AUSTRALIA PTY LIMITED | AU |  |
| [AS137816](https://bgp.tools/as/137816) | CLOUDNET-AS-AP - Cloud Net Technologies Limited | HK |  |
| [AS138754](https://bgp.tools/as/138754) | KVBPL-AS-IN - Kerala Vision Broad Band Private Limited | IN |  |
| [AS138915](https://bgp.tools/as/138915) | KAOPU-HK - Kaopu Cloud HK Limited | HK |  |
| [AS138997](https://bgp.tools/as/138997) | EDCL-AS-AP - Eons Data Communications Limited | HK |  |
| [AS139646](https://bgp.tools/as/139646) | HONG7-AS-AP - HONG KONG LIGHTLAYER TECHNOLOGY CO., LIMITED | HK |  |
| [AS139659](https://bgp.tools/as/139659) | LUCID-AS-AP - LUCIDACLOUD LIMITED | HK |  |
| [AS139989](https://bgp.tools/as/139989) | IDNIC-ATHAMEDIANET-AS-ID - CV Atha Media Prima | ID |  |
| [AS140227](https://bgp.tools/as/140227) | HKCICL-AS-AP - Hong Kong Communications International Co., Limited | HK |  |
| [AS140443](https://bgp.tools/as/140443) | IDNIC-HERZA-AS-ID - PT Herza Digital Indonesia | ID |  |
| [AS140457](https://bgp.tools/as/140457) | IMEDIANET-AS-ID - PT Ikhlas Cipta Teknologi | ID |  |
| [AS141312](https://bgp.tools/as/141312) | ASPIRAR-AS - Aspirare Technologies Private Limited | IN |  |
| [AS141995](https://bgp.tools/as/141995) | CAPL-AS-AP - Contabo Asia Private Limited | SG |  |
| [AS146943](https://bgp.tools/as/146943) | TIER4CLOU-AS - Tier 4 Cloud Services | IN |  |
| [AS149042](https://bgp.tools/as/149042) | SITCL-AS-AP - Silicon Cloud Global (US) | HK |  |
| [AS150436](https://bgp.tools/as/150436) | BYTEPLUS-AS-AP - Byteplus Pte. Ltd. | SG |  |
| [AS151151](https://bgp.tools/as/151151) | FLEXEERE-AS-IN - Flexeere It Solutions Private Limited | IN |  |
| [AS151338](https://bgp.tools/as/151338) | POLONETWORK-AS-AP - POLONETWORK LIMITED | HK |  |
| [AS151690](https://bgp.tools/as/151690) | FAB1-AS-IN - FAB FIVE NETWORK PRIVATE LIMITED | IN |  |
| [AS151704](https://bgp.tools/as/151704) | BHARATDC-AS - BHARAT DATACENTER | IN |  |
| [AS152565](https://bgp.tools/as/152565) | JOYSVC-AS-IN - JOY SERVICES | IN |  |
| [AS152672](https://bgp.tools/as/152672) | AIYUN-AS-AP - Aiyun (HK) Network | CN |  |
| [AS153366](https://bgp.tools/as/153366) | ADVPS-AS-AP - ADVPS SERVICES | IN |  |
| [AS153531](https://bgp.tools/as/153531) | DCITPL-AS-AP - DATAGEEKS CLOUD IP TECHNOLOGY PRIVATE LIMITED | IN |  |
| [AS153952](https://bgp.tools/as/153952) | HXL-AS-AP - HongKong XIYE Limited | HK |  |
| [AS153997](https://bgp.tools/as/153997) | PROJECTELIV-AS-AP - PROJECT ELIV | KR |  |
| [AS198967](https://bgp.tools/as/198967) | BITel-Gesellschaft-fuer-Telekommunikation-AS BITel Gesellschaft fuer Telekommunikation mbH | DE |  |
| [AS199524](https://bgp.tools/as/199524) | GCORE G-Core Labs S.A. | LU |  |
| [AS199699](https://bgp.tools/as/199699) | GAMGROUP-ITALIA GAMGROUP SRL | IT |  |
| [AS199829](https://bgp.tools/as/199829) | Akronic-Network Akronic Network LTDA | BR |  |
| [AS200325](https://bgp.tools/as/200325) | BunnyCDN BUNNYWAY, informacijske storitve d.o.o. | SI |  |
| [AS200435](https://bgp.tools/as/200435) | AS_DTHTDC Titan DataCenters France SAS | FR |  |
| [AS200547](https://bgp.tools/as/200547) | MTKSRL MTK S.R.L. | IT |  |
| [AS200736](https://bgp.tools/as/200736) | INALAN MEDIANET INVEST AE | GR |  |
| [AS200904](https://bgp.tools/as/200904) | FOXCLOUD FOXCLOUD LLP | GB |  |
| [AS201217](https://bgp.tools/as/201217) | radishcloud RADISHCLOUD TECHNOLOGY LLC | US |  |
| [AS201814](https://bgp.tools/as/201814) | Mevspace MEVSPACE sp. z o.o. | PL |  |
| [AS201838](https://bgp.tools/as/201838) | ASN-COMMUNITYFIBRE Community Fibre Limited | GB |  |
| [AS201924](https://bgp.tools/as/201924) | LERTAS-AS ENAHOST s.r.o. | SK |  |
| [AS201971](https://bgp.tools/as/201971) | CreeperHostLTD-AS CreeperHost LTD | GB |  |
| [AS202042](https://bgp.tools/as/202042) | SKROUTZ-GR Skroutz Internet Services S.A. | GR |  |
| [AS202053](https://bgp.tools/as/202053) | UPCLOUD UpCloud Ltd | FI |  |
| [AS202412](https://bgp.tools/as/202412) | OMEGATECH-AS Omegatech LTD | SC |  |
| [AS202422](https://bgp.tools/as/202422) | GHOST G-Core Labs S.A. | LU |  |
| [AS202662](https://bgp.tools/as/202662) | AS-Hytron Hytron Network Services Limited | HK |  |
| [AS202673](https://bgp.tools/as/202673) | OHZ Ohz Digital S.L. | ES |  |
| [AS202675](https://bgp.tools/as/202675) | KELIWEB Keliweb S.R.L | IT |  |
| [AS203268](https://bgp.tools/as/203268) | Digital-Technology-AS Digital Technology Co.Ltd. | SA |  |
| [AS203380](https://bgp.tools/as/203380) | DAInternationalGroup DA International Group Ltd. | BG |  |
| [AS203833](https://bgp.tools/as/203833) | AT-FIRSTCOLO firstcolo GmbH | DE |  |
| [AS204731](https://bgp.tools/as/204731) | fibrenest FIBRENEST LIMITED | GB |  |
| [AS205759](https://bgp.tools/as/205759) | _не найден в RIPE asnames_ | — |  |
| [AS205771](https://bgp.tools/as/205771) | OCTAPLUSUK OCTAPLUS NETWORKS LTD | GB |  |
| [AS206934](https://bgp.tools/as/206934) | BFC-UK Beeks Financial Cloud Ltd | GB |  |
| [AS206947](https://bgp.tools/as/206947) | WIFIMULTIMEDIA Cosimo Vitale trading as WIFI MULTIMEDIA | IT |  |
| [AS207567](https://bgp.tools/as/207567) | _не найден в RIPE asnames_ | — |  |
| [AS207695](https://bgp.tools/as/207695) | dataflair Mario Kurz trading as LUME Solutions | DE |  |
| [AS208621](https://bgp.tools/as/208621) | logicforge LogicForge Limited | GB |  |
| [AS208636](https://bgp.tools/as/208636) | SDC SDC Hosting and Support Ltd | GB |  |
| [AS209049](https://bgp.tools/as/209049) | MICHCOM MICHCOM LIMITED | SL |  |
| [AS209058](https://bgp.tools/as/209058) | ismartframe ISMARTFRAME SRL | IT |  |
| [AS209087](https://bgp.tools/as/209087) | OD-AS Oeste Digital S.L. | ES |  |
| [AS209153](https://bgp.tools/as/209153) | ARVID Arvid Logicum OU | EE |  |
| [AS209170](https://bgp.tools/as/209170) | NOVATELDIGITAL NOVATEL DIGITAL, SL | ES |  |
| [AS209240](https://bgp.tools/as/209240) | isanet ISA.NET Sh.p.k. | AL |  |
| [AS209242](https://bgp.tools/as/209242) | CLOUDFLARESPECTRUM Cloudflare London, LLC | US |  |
| [AS209265](https://bgp.tools/as/209265) | INFINITYLOOP INFINITY LOOP SLU | AD |  |
| [AS209312](https://bgp.tools/as/209312) | COMPASS-AS Compass Education Holdings Limited | IE |  |
| [AS209326](https://bgp.tools/as/209326) | CF-001 AMPHORA TRADING LTD | GB |  |
| [AS209360](https://bgp.tools/as/209360) | bulud Bulud Telecom LLC | AZ |  |
| [AS209372](https://bgp.tools/as/209372) | WSTelecom_Customers WS Telecom Inc | US |  |
| [AS209479](https://bgp.tools/as/209479) | GTO KOESIO Networks SAS | FR |  |
| [AS209492](https://bgp.tools/as/209492) | ITSARRIA INFORMATICA Y TELECOMUNICACIONES SARRIA S.L. | ES |  |
| [AS209529](https://bgp.tools/as/209529) | wiber WBR SRL | IT |  |
| [AS209535](https://bgp.tools/as/209535) | ITEGAL ITEGAL SERVICIOS TIC S.L. | ES |  |
| [AS209561](https://bgp.tools/as/209561) | DVGlobalBV D&V Global B.V. | NL |  |
| [AS209589](https://bgp.tools/as/209589) | VOITICSL VOITIC, SL | ES |  |
| [AS209591](https://bgp.tools/as/209591) | FLYNETWORK Fly Network Srl | IT |  |
| [AS209630](https://bgp.tools/as/209630) | KREDIT-AS LLC VASH KREDIT BANK | UA |  |
| [AS209671](https://bgp.tools/as/209671) | QRATOR-SW Qrator Labs CZ s.r.o. | CZ |  |
| [AS209703](https://bgp.tools/as/209703) | XPERIENTIA Experientia Systems, SL | ES |  |
| [AS209753](https://bgp.tools/as/209753) | SMARTEN Smarten Ltd | IL |  |
| [AS209765](https://bgp.tools/as/209765) | AspireMedia ASPIRE MEDIA GROUP LIMITED | GB |  |
| [AS209784](https://bgp.tools/as/209784) | WIFISAX-NET WIFISAX GmbH | DE |  |
| [AS209835](https://bgp.tools/as/209835) | AVANZAFIBRA Despliegue de Redes de Telecomunicaciones S.L. | ES |  |
| [AS209920](https://bgp.tools/as/209920) | Zetark ZETARK SAS | FR |  |
| [AS209980](https://bgp.tools/as/209980) | Marlink-EU-OMNIACCESS Marlink AS | NO |  |
| [AS209992](https://bgp.tools/as/209992) | IT-TELWEB Telweb s.r.l. | IT |  |
| [AS210743](https://bgp.tools/as/210743) | BABBAR-AS BABBAR SAS | FR |  |
| [AS210869](https://bgp.tools/as/210869) | GLC-NETCOM GLC NETCOM S.R.L | IT |  |
| [AS210874](https://bgp.tools/as/210874) | box-broadband Box Broadband Limited | GB |  |
| [AS210893](https://bgp.tools/as/210893) | LAYEREDTECH Layered Technologies Limited | GB |  |
| [AS211157](https://bgp.tools/as/211157) | Telegram-AS Telegram Messenger Inc | VG |  |
| [AS211358](https://bgp.tools/as/211358) | AS-IPV6GO Patrizio Palumbo | IT |  |
| [AS211808](https://bgp.tools/as/211808) | fibrotel APROOP TELECOM S.L.U | ES |  |
| [AS211812](https://bgp.tools/as/211812) | SYAGE-AS1 SYAGE SAS | FR |  |
| [AS211826](https://bgp.tools/as/211826) | ISTQSERVERS-AS Stability for Integrated Server Hosting Ltd | JO |  |
| [AS211829](https://bgp.tools/as/211829) | Zaha ZHA ARCHITECTS LIMITED | GB |  |
| [AS211865](https://bgp.tools/as/211865) | ASN-MONDOHITECH Vito Aiuto trading as Mondo Hi-Tech SNC | IT |  |
| [AS212238](https://bgp.tools/as/212238) | CDNEXT Datacamp Limited | GB |  |
| [AS212317](https://bgp.tools/as/212317) | HETZNER-CLOUD3-AS Hetzner Online GmbH | DE |  |
| [AS212636](https://bgp.tools/as/212636) | s2bnet S2B-NET SARL | FR |  |
| [AS212637](https://bgp.tools/as/212637) | LightNet LightNet Sh.p.k. | AL |  |
| [AS213035](https://bgp.tools/as/213035) | AS-SERVERION Des Capital B.V. | NL |  |
| [AS213122](https://bgp.tools/as/213122) | HYONIX Krixe Pte. Ltd. | SG |  |
| [AS213230](https://bgp.tools/as/213230) | HETZNER-CLOUD2-AS Hetzner Online GmbH | DE |  |
| [AS213790](https://bgp.tools/as/213790) | LimitedNetwork-AS Limited Network LTD | GB |  |
| [AS213873](https://bgp.tools/as/213873) | OUIDO-Hosting MOJI SAS | FR |  |
| [AS213881](https://bgp.tools/as/213881) | OUR OUR Technology LLC | AZ |  |
| [AS213900](https://bgp.tools/as/213900) | rs RS Computers L.L.C | AL |  |
| [AS214041](https://bgp.tools/as/214041) | TREAS Dokunmatik Ekran Teknolojileri Bilisim Insaat Tic. Ltd. Sti. | TR |  |
| [AS214206](https://bgp.tools/as/214206) | Four-Seasons-Hosting Four Seasons Hosting LLC | US |  |
| [AS215691](https://bgp.tools/as/215691) | HOSTEALO AP INTERACTIVE SOLUTIONS SL | ES |  |
| [AS215762](https://bgp.tools/as/215762) | bulletgroup Bullet Group LTD | BG |  |
| [AS215826](https://bgp.tools/as/215826) | _не найден в RIPE asnames_ | — |  |
| [AS215939](https://bgp.tools/as/215939) | _не найден в RIPE asnames_ | — |  |
| [AS216221](https://bgp.tools/as/216221) | _не найден в RIPE asnames_ | — |  |
| [AS263237](https://bgp.tools/as/263237) | AS263237 - PowerHost Telecom SPA | CL |  |
| [AS263693](https://bgp.tools/as/263693) | AS263693 - WICORP SA | AR |  |
| [AS263807](https://bgp.tools/as/263807) | AS263807 - MEDIASTREAM SPA | CL |  |
| [AS263812](https://bgp.tools/as/263812) | AS263812 - SONDATECH S.A.S. | AR |  |
| [AS263834](https://bgp.tools/as/263834) | AS263834 - VILLA GESELL TELEVISION COMUNITARIA S.A. | AR |  |
| [AS264617](https://bgp.tools/as/264617) | AS264617 - GRUPO PANAGLOBAL 15 S.A | PA |  |
| [AS265484](https://bgp.tools/as/265484) | AS265484 - CLICK ENTER LTDA - ME | BR |  |
| [AS266444](https://bgp.tools/as/266444) | AS266444 - 3L CLOUD INTERNET SERVICES LTDA - EPP | BR |  |
| [AS266602](https://bgp.tools/as/266602) | AS266602 - ODATA S.A. | BR |  |
| [AS267212](https://bgp.tools/as/267212) | AS267212 - WEB 8 DATA CENTER LTDA | BR |  |
| [AS268581](https://bgp.tools/as/268581) | AS268581 - QNAX LTDA | BR |  |
| [AS269070](https://bgp.tools/as/269070) | AS269070 - Hostzone Tecnologia LTDA | BR |  |
| [AS271761](https://bgp.tools/as/271761) | AS271761 - CLICK FIBRA TELECOMUNICACOES LTDA | BR |  |
| [AS272575](https://bgp.tools/as/272575) | AS272575 - DELTA R SEGURANCA E SERVICOS | BR |  |
| [AS272611](https://bgp.tools/as/272611) | AS272611 - Pecorari Cloud | BR |  |
| [AS274113](https://bgp.tools/as/274113) | AS274113 - CINTELSUR PERU S.A.C. | PE |  |
| [AS274115](https://bgp.tools/as/274115) | AS274115 - INTERNET Y TELEVISION S.A.S. | CO |  |
| [AS274116](https://bgp.tools/as/274116) | AS274116 - CTV CHICLIN E.I.R.L. | PE |  |
| [AS274117](https://bgp.tools/as/274117) | AS274117 - SUPER-NET TELECOM C.A | VE |  |
| [AS274118](https://bgp.tools/as/274118) | AS274118 - T AND T NETWORKS SOLUTIONS, C.A. | VE |  |
| [AS274119](https://bgp.tools/as/274119) | AS274119 - GRUPO VERNET INTERNET S. A. S. | AR |  |
| [AS328073](https://bgp.tools/as/328073) | Ion Telecom and Technology - Ion Telecom and Technology | LY |  |
| [AS328867](https://bgp.tools/as/328867) | Corebach Backbone SARL - Corebach Backbone SARL | MA |  |
| [AS393398](https://bgp.tools/as/393398) | ASN-DIS - 1515 ROUNDTABLE DR PROPERTY, LLC | US |  |
| [AS393457](https://bgp.tools/as/393457) | HCETELECOM - Hamilton Community Enterprises | CA |  |
| [AS393511](https://bgp.tools/as/393511) | NUV-AS01 - Nuvollo | CA |  |
| [AS393515](https://bgp.tools/as/393515) | _не найден в RIPE asnames_ | — |  |
| [AS393925](https://bgp.tools/as/393925) | SAMUEL-A-RAMIREZ-AS - Samuel A. Ramirez & Company, Inc | US |  |
| [AS393929](https://bgp.tools/as/393929) | SIMPATICO - Simpatico Systems | US |  |
| [AS394073](https://bgp.tools/as/394073) | BUNGIE-INC - Bungie Inc. | US |  |
| [AS394093](https://bgp.tools/as/394093) | HS-ASN - Hallmark Sweet, INC | US |  |
| [AS394256](https://bgp.tools/as/394256) | CLOUDSINGULARITY - Tech Futures Interactive Inc. | CA |  |
| [AS394869](https://bgp.tools/as/394869) | APNC - Asia Pacific Network Corporation | US |  |
| [AS395354](https://bgp.tools/as/395354) | ASN-STARRY - Starry, Inc. | US |  |
| [AS395668](https://bgp.tools/as/395668) | EFM-ENTERPRISE-FLEET-MGMT - Enterprise Fleet Management, Inc | US |  |
| [AS395717](https://bgp.tools/as/395717) | BLUEARCHIVE-ZONE-1 - Wasabi Technologies, Inc. | US |  |
| [AS396026](https://bgp.tools/as/396026) | DEASIL-NETWORKS - Deasil Networks | US |  |
| [AS396037](https://bgp.tools/as/396037) | SOLSTICE-AM - Honeywell International Inc. | US |  |
| [AS396051](https://bgp.tools/as/396051) | PABOE - Perth Amboy Board of Education | US |  |
| [AS396073](https://bgp.tools/as/396073) | MAJESTIC-HOSTING-01 - Majestic Hosting Solutions, LLC | US |  |
| [AS396860](https://bgp.tools/as/396860) | MORNET-COMMUNICATIONS - MORnet Communications, LLC | US |  |
| [AS396868](https://bgp.tools/as/396868) | SMBC-CM - SMBC Capital Markets, Inc. | US |  |
| [AS396982](https://bgp.tools/as/396982) | GOOGLE-CLOUD-PLATFORM - Google LLC | US |  |
| [AS396990](https://bgp.tools/as/396990) | CTS-MONTICELLO - Monticello - Wayne County Telecommunication Board | US |  |
| [AS396998](https://bgp.tools/as/396998) | PATH-NETWORK - Path Network, Inc. | US |  |
| [AS397032](https://bgp.tools/as/397032) | SPARKED - SPARKED HOST LLC | US |  |
| [AS397162](https://bgp.tools/as/397162) | SUMOFIBER-IDAHO - Sumofiber | US |  |
| [AS397373](https://bgp.tools/as/397373) | H4Y-TECHNOLOGIES - H4Y Technologies LLC | US |  |
| [AS397377](https://bgp.tools/as/397377) | ESTES-PARK - Town of Estes Park | US |  |
| [AS398343](https://bgp.tools/as/398343) | BAXET-GROUP - Baxet Group Inc. | US |  |
| [AS398465](https://bgp.tools/as/398465) | RACKDOG-LLC - Rackdog, LLC | US |  |
| [AS398478](https://bgp.tools/as/398478) | PEG-HK - PEG TECH INC | US |  |
| [AS398721](https://bgp.tools/as/398721) | OXIO-ASN-01 - OXIO | CA |  |
| [AS398823](https://bgp.tools/as/398823) | PEG-LA - PEG TECH INC | US |  |
| [AS399122](https://bgp.tools/as/399122) | AS-VPSHOUSE - VPS House Technology Group LLC | US |  |
| [AS399275](https://bgp.tools/as/399275) | SOLID - Solid Systems LLC | US |  |
| [AS399377](https://bgp.tools/as/399377) | DESERTGATE - DesertGate Internet LLC | US |  |
| [AS399647](https://bgp.tools/as/399647) | RUMBLE - Rumble USA Inc. | US |  |
| [AS399804](https://bgp.tools/as/399804) | HOSTODO - Hostodo | US |  |
| [AS400211](https://bgp.tools/as/400211) | PORT80 - Port 80 | US |  |
| [AS400810](https://bgp.tools/as/400810) | BREEZETECH - BreezeHost | US |  |
| [AS400897](https://bgp.tools/as/400897) | PETROSKY - PETROSKY CLOUD LLC | US |  |
| [AS400940](https://bgp.tools/as/400940) | RAILWAY - Railway | US |  |
| [AS401486](https://bgp.tools/as/401486) | RAVNIX - RAVNIX LLC | US |  |
| [AS401560](https://bgp.tools/as/401560) | ONECABLE - OneCable Network LLC | US |  |

</details>
