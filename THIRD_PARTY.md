# 第三方元件與授權

執行檔包含下列元件，各元件的授權全文收錄在 `licenses/`。

| 元件 | 版本 | 授權 |
| --- | --- | --- |
| github.com/cilium/ebpf | v0.22.0 | MIT |
| github.com/coder/websocket | v1.8.17 | ISC |
| github.com/corazawaf/coraza-coreruleset/v4 | v4.25.0 | Apache-2.0 |
| github.com/corazawaf/coraza/v3 | v3.9.0 | Apache-2.0 |
| github.com/corazawaf/libinjection-go | v0.3.7 | BSD |
| github.com/ebitengine/purego（只用於 scrubd-gpu） | v0.11.3 | Apache-2.0 |
| github.com/goccy/go-json | v0.10.5 | MIT |
| github.com/goccy/go-yaml | v1.19.2 | MIT |
| github.com/godbus/dbus/v5 | v5.2.4 | BSD |
| github.com/gotnospirit/makeplural | v0.0.0-20180622080156-a5f48d94d976 | BSD |
| github.com/gotnospirit/messageformat | v0.0.0-20221001023931-dfe49f1eb092 | BSD |
| github.com/insomniacslk/dhcp | v0.0.0-20261014062924-c6bb46ad3f3a | BSD |
| github.com/josharian/native | v1.1.0 | MIT |
| github.com/kaptinlin/go-i18n | v0.1.4 | MIT |
| github.com/kaptinlin/jsonschema | v0.4.6 | MIT |
| github.com/kardianos/service | v1.3.0 | Zlib |
| github.com/mdlayher/packet | v1.1.2 | MIT |
| github.com/mdlayher/socket | v0.5.1 | MIT |
| github.com/petar-dambovaliev/aho-corasick | v0.0.0-20250424160509-463d218d4745 | MIT |
| github.com/tailscale/wf（僅 Windows 代理） | v0.0.0-20261217075928-a7e78b7e3968 | BSD |
| github.com/phpdave11/gofpdi | v1.0.14-0.20211212211723-1f10f9844311 | MIT |
| github.com/pierrec/lz4/v4 | v4.1.14 | BSD |
| github.com/pkg/errors | v0.8.1 | BSD |
| github.com/signintech/gopdf | v0.41.0 | MIT |
| github.com/tidwall/gjson | v1.18.0 | MIT |
| github.com/tidwall/match | v1.1.1 | MIT |
| github.com/tidwall/pretty | v1.2.1 | MIT |
| github.com/u-root/uio | v0.0.0-20230220225925-ffce2a382923 | BSD |
| github.com/valllabh/ocsf-schema-golang | v1.0.3 | Apache-2.0 |
| github.com/therootcompany/xz | v1.0.1 | CC0-1.0 |
| github.com/vishvananda/netlink | v1.3.1 | Apache-2.0 |
| github.com/vishvananda/netns | v0.0.5 | Apache-2.0 |
| go4.org/netipx（僅 Windows 代理） | v0.0.0-20260823151212-3075585bcbeb | BSD |
| go.yaml.in/yaml/v3 | v3.0.6 | Apache-2.0 |
| golang.org/x/crypto | v0.62.0 | BSD |
| golang.org/x/net | v0.65.0 | BSD |
| golang.org/x/sync | v0.25.0 | BSD |
| golang.org/x/sys | v0.51.0 | BSD |
| golang.org/x/term | v0.49.0 | BSD |
| golang.org/x/text | v0.45.0 | BSD |
| google.golang.org/protobuf | v1.36.11 | BSD |
| rsc.io/binaryregexp | v0.2.0 | BSD |
| rsc.io/qr | v0.2.0 | BSD |
| Noto Sans TC（PDF 報告的字型，已移除排版特性） | google/fonts 2026-12 | OFL-1.1 |
| guacamole-common-js | 1.6.0 | Apache-2.0 |
| github.com/v2fly/domain-list-community（應用特徵資料） | 2026-12 節錄 | MIT |

下列程式獨立執行，不包含在執行檔內：nftables、pppd（PPPoE 撥號使用，由發行版提供）、Apache Guacamole guacd（Apache-2.0）、AdGuard Home（GPL-3.0）、Suricata（GPL-2.0）。

動態名單資料由 [The Spamhaus Project](https://www.spamhaus.org/drop/) 與美國 [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) 提供，使用時請遵守各自的條款；備用名單來自 [FireHOL](https://github.com/firehol/blocklist-ipsets) 的鏡像。[IPsum](https://github.com/stamparm/ipsum) 採用 Unlicense。

漏洞資料由系統在執行時下載，不包含在執行檔內：美國 [NVD](https://nvd.nist.gov/)，備用來源是 [nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds)。本產品使用 NVD 的資料，但未獲 NVD 背書或認證。

國家與 ASN 資料由系統在執行時下載，不包含在執行檔內：[ip-location-db](https://github.com/sapics/ip-location-db) 的 user-country 與 origin-asn，以及 [IPtoASN](https://iptoasn.com/)，皆為公眾領域（PDDL 1.0）。

外部加密 DNS 的名單同樣在執行時下載，不包含在執行檔內：[DoH-IP-blocklists](https://github.com/dibdot/DoH-IP-blocklists)，備用為 [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists)，兩者皆採用 GPL-3.0。
