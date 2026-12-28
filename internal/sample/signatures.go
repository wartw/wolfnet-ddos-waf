package sample

// signature 是一種已知攻擊的特徵。連接埠為 0 代表不限，UDP 為 false 代表 TCP。
type signature struct {
	ID, Name string
	Text     string
	NoCase   bool
	UDP      bool
	Port     uint16 // 來源或目的連接埠其中之一符合即可
}

// signatures 是內建特徵。只收錄公開且容易辨識的內容；加密流量與其他變形不在涵蓋範圍，
// 完整的封包規則檢查請使用 Suricata。
var signatures = []signature{
	// 反射放大攻擊與服務探測
	{"dns-any", "DNS ANY 查詢（反射放大）", "\x00\xff\x00\x01", false, true, 53},
	{"ntp-monlist-req", "NTP monlist 要求", "\x17\x00\x03\x2a", false, true, 123},
	{"ntp-monlist-res", "NTP monlist 回應（反射放大）", "\xd7\x00\x03\x2a", false, true, 123},
	{"ssdp-search", "SSDP 探測", "M-SEARCH *", false, true, 1900},
	{"ssdp-res", "SSDP 回應（反射放大）", "HTTP/1.1 200 OK", false, true, 1900},
	{"memcached", "Memcached 回應（反射放大）", "VALUE ", false, true, 11211},
	{"cldap", "CLDAP 回應（反射放大）", "subschemaSubentry", true, true, 389},
	{"chargen", "CharGEN 回應（反射放大）", "!\"#$%&'()*+,-./0123456789", false, true, 19},
	{"wsd", "WS-Discovery（反射放大）", "schemas.xmlsoap.org/ws/2005/04/discovery", true, true, 3702},
	{"mdns", "mDNS 服務列舉", "\x09_services\x07_dns-sd\x04_udp\x05local", true, true, 5353},
	{"a2s", "遊戲伺服器查詢（A2S_INFO）", "\xff\xff\xff\xffTSource Engine Query", false, true, 0},
	{"quake", "遊戲伺服器查詢（getstatus）", "\xff\xff\xff\xffgetstatus", false, true, 0},
	{"sip-options", "SIP OPTIONS 探測", "OPTIONS sip:", false, true, 5060},
	{"sip-register", "SIP REGISTER 嘗試", "REGISTER sip:", false, true, 5060},
	// 漏洞攻擊
	{"log4shell", "Log4Shell（CVE-2021-44228）", "${jndi:", true, false, 0},
	{"shellshock", "Shellshock（CVE-2014-6271）", "() { :;}", false, false, 0},
	{"apache-traversal", "Apache 路徑穿越（CVE-2021-41773）", "/.%2e/", true, false, 0},
	{"phpunit", "PHPUnit 遠端執行（CVE-2017-9841）", "/phpunit/src/util/php/eval-stdin.php", true, false, 0},
	{"thinkphp", "ThinkPHP 遠端執行（CVE-2018-20062）", "invokefunction&function=call_user_func_array", true, false, 0},
	{"laravel-ignition", "Laravel Ignition 遠端執行（CVE-2021-3129）", "/_ignition/execute-solution", true, false, 0},
	{"php-cgi", "PHP CGI 參數注入（CVE-2024-4577）", "allow_url_include", true, false, 0},
	{"huawei-hg532", "Huawei HG532 遠端執行（CVE-2017-17215）", "/ctrlt/DeviceUpgrade_1", true, false, 0},
	{"gpon", "GPON 路由器遠端執行（CVE-2018-10561）", "/GponForm/diag_Form", true, false, 0},
	{"realtek-sdk", "Realtek SDK 遠端執行（CVE-2014-8361）", "/picsdesc.xml", true, false, 0},
	{"tplink-ax21", "TP-Link AX21 遠端執行（CVE-2023-1389）", "/cgi-bin/luci/;stok=/locale", true, false, 0},
	{"mirai-shell", "殭屍網路散播（MVPower DVR）", "/shell?cd+/tmp", true, false, 0},
	{"hnap", "D-Link HNAP 攻擊", "/HNAP1", true, false, 0},
}
