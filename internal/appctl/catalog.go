// Package appctl 是應用程式控制：辨識每條連線屬於哪個應用，再依規則放行或封鎖。
//
// 網域資料取自免費的 v2fly/domain-list-community（MIT），執行檔內附一份，並可由動態名單更新。
package appctl

import (
	"bufio"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"strings"
)

// App 是一個可辨識的應用。
type App struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	lists    []string // 使用的網域清單
	domains  []string // 清單以外另外補充的網域
}

// Category 是應用的分類。
type Category struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Categories 依介面顯示順序列出所有分類。
var Categories = []Category{
	{"social", "社群"}, {"chat", "通訊"}, {"video", "影音"}, {"music", "音樂"}, {"game", "遊戲"}, {"ai", "AI 服務"},
	{"file", "雲端硬碟與檔案"}, {"remote", "遠端控制"}, {"vpn", "VPN 與翻牆"}, {"p2p", "P2P 下載"}, {"crypto", "加密貨幣"},
	{"adult", "成人內容"}, {"ads", "廣告與追蹤"}, {"shop", "購物"}, {"finance", "金融"}, {"work", "辦公與開發"}, {"system", "系統與雲端服務"}, {"protocol", "通訊協定"},
}

// 沒有對應到特定服務時使用的應用代號。
const (
	appTLS     = "tls"
	appHTTP    = "http"
	appQUIC    = "quic"
	appUnknown = "unknown"
)

// apps 是內建的應用目錄。同一個網域出現在多個應用時，條件較精確的網域優先；
// 一樣精確時以排在前面的為準，因此專屬服務要放在整家公司的清單之前。
var apps = []App{
	{ID: "youtube", Name: "YouTube", Category: "video", lists: []string{"youtube"}},
	{ID: "netflix", Name: "Netflix", Category: "video", lists: []string{"netflix"}},
	{ID: "disney", Name: "Disney+", Category: "video", lists: []string{"disney"}},
	{ID: "primevideo", Name: "Prime Video", Category: "video", lists: []string{"primevideo"}},
	{ID: "hbo", Name: "HBO Max", Category: "video", lists: []string{"hbo"}},
	{ID: "twitch", Name: "Twitch", Category: "video", lists: []string{"twitch"}},
	{ID: "bilibili", Name: "哔哩哔哩", Category: "video", lists: []string{"bilibili"}},
	{ID: "iqiyi", Name: "愛奇藝", Category: "video", lists: []string{"iqiyi"}},
	{ID: "youku", Name: "優酷", Category: "video", lists: []string{"youku"}},
	{ID: "kktv", Name: "KKTV", Category: "video", lists: []string{"kktv"}},
	{ID: "hamivideo", Name: "Hami Video", Category: "video", lists: []string{"hamivideo"}},
	{ID: "litv", Name: "LiTV", Category: "video", lists: []string{"litv"}},
	{ID: "catchplay", Name: "CATCHPLAY+", Category: "video", lists: []string{"catchplay"}},
	{ID: "bahamut", Name: "巴哈姆特", Category: "video", lists: []string{"bahamut"}},
	{ID: "vimeo", Name: "Vimeo", Category: "video", lists: []string{"vimeo"}},
	{ID: "dailymotion", Name: "Dailymotion", Category: "video", lists: []string{"dailymotion"}},

	{ID: "spotify", Name: "Spotify", Category: "music", lists: []string{"spotify"}},
	{ID: "kkbox", Name: "KKBOX", Category: "music", lists: []string{"kkbox"}},
	{ID: "apple-music", Name: "Apple Music", Category: "music", lists: []string{"apple-music"}},
	{ID: "soundcloud", Name: "SoundCloud", Category: "music", lists: []string{"soundcloud"}},

	{ID: "messenger", Name: "Messenger", Category: "chat", lists: []string{"messenger"}},
	{ID: "whatsapp", Name: "WhatsApp", Category: "chat", lists: []string{"whatsapp"}},
	{ID: "line", Name: "LINE", Category: "chat", lists: []string{"line"}},
	{ID: "telegram", Name: "Telegram", Category: "chat", lists: []string{"telegram"}},
	{ID: "signal", Name: "Signal", Category: "chat", lists: []string{"signal"}},
	{ID: "discord", Name: "Discord", Category: "chat", lists: []string{"discord"}},
	{ID: "wechat", Name: "微信", Category: "chat", domains: []string{"wechat.com", "weixin.qq.com", "wx.qq.com", "servicewechat.com", "weixinbridge.com"}},
	{ID: "kakao", Name: "KakaoTalk", Category: "chat", lists: []string{"kakao"}},
	{ID: "viber", Name: "Viber", Category: "chat", lists: []string{"viber"}},

	{ID: "threads", Name: "Threads", Category: "social", lists: []string{"threads"}},
	{ID: "instagram", Name: "Instagram", Category: "social", lists: []string{"instagram"}},
	{ID: "facebook", Name: "Facebook", Category: "social", lists: []string{"facebook"}},
	{ID: "tiktok", Name: "TikTok", Category: "social", lists: []string{"tiktok"}},
	{ID: "douyin", Name: "抖音", Category: "social", lists: []string{"douyin"}},
	{ID: "xiaohongshu", Name: "小紅書", Category: "social", lists: []string{"xiaohongshu"}},
	{ID: "x", Name: "X（Twitter）", Category: "social", lists: []string{"twitter"}},
	{ID: "reddit", Name: "Reddit", Category: "social", lists: []string{"reddit"}},
	{ID: "linkedin", Name: "LinkedIn", Category: "social", lists: []string{"linkedin"}},
	{ID: "pinterest", Name: "Pinterest", Category: "social", lists: []string{"pinterest"}},
	{ID: "snapchat", Name: "Snapchat", Category: "social", lists: []string{"snap"}},
	{ID: "bluesky", Name: "Bluesky", Category: "social", lists: []string{"bluesky"}},
	{ID: "dcard", Name: "Dcard", Category: "social", lists: []string{"dcard"}},
	{ID: "ptt", Name: "PTT", Category: "social", lists: []string{"ptt"}},

	{ID: "openai", Name: "ChatGPT", Category: "ai", lists: []string{"openai"}},
	{ID: "claude", Name: "Claude", Category: "ai", lists: []string{"anthropic"}},
	{ID: "gemini", Name: "Gemini", Category: "ai", lists: []string{"google-gemini"}},
	{ID: "copilot", Name: "GitHub Copilot", Category: "ai", lists: []string{"github-copilot"}},
	{ID: "deepseek", Name: "DeepSeek", Category: "ai", lists: []string{"deepseek"}},
	{ID: "perplexity", Name: "Perplexity", Category: "ai", lists: []string{"perplexity"}},
	{ID: "grok", Name: "Grok", Category: "ai", lists: []string{"xai"}},
	{ID: "ai-other", Name: "其他 AI 服務", Category: "ai", lists: []string{"category-ai-!cn", "category-ai-cn"}},

	{ID: "steam", Name: "Steam", Category: "game", lists: []string{"steam"}},
	{ID: "roblox", Name: "Roblox", Category: "game", lists: []string{"roblox"}},
	{ID: "epicgames", Name: "Epic Games", Category: "game", lists: []string{"epicgames"}},
	{ID: "riot", Name: "Riot Games", Category: "game", lists: []string{"riot"}},
	{ID: "blizzard", Name: "Blizzard", Category: "game", lists: []string{"blizzard"}},
	{ID: "garena", Name: "Garena", Category: "game", lists: []string{"garena"}},
	{ID: "hoyoverse", Name: "HoYoverse", Category: "game", lists: []string{"hoyoverse"}},
	{ID: "playstation", Name: "PlayStation", Category: "game", lists: []string{"playstation"}},
	{ID: "xbox", Name: "Xbox", Category: "game", lists: []string{"xbox"}},
	{ID: "nintendo", Name: "Nintendo", Category: "game", lists: []string{"nintendo"}},
	{ID: "game-other", Name: "其他遊戲", Category: "game", lists: []string{"category-games"}},

	{ID: "gdrive", Name: "Google 雲端硬碟", Category: "file", domains: []string{"drive.google.com", "drive.usercontent.google.com", "docs.google.com"}},
	{ID: "onedrive", Name: "OneDrive", Category: "file", lists: []string{"onedrive"}},
	{ID: "dropbox", Name: "Dropbox", Category: "file", lists: []string{"dropbox"}},
	{ID: "icloud", Name: "iCloud", Category: "file", lists: []string{"icloud"}},
	{ID: "mega", Name: "MEGA", Category: "file", lists: []string{"mega"}},
	{ID: "pastebin", Name: "Pastebin", Category: "file", lists: []string{"pastebin"}},
	{ID: "file-other", Name: "其他網路硬碟", Category: "file", lists: []string{"category-netdisk-!cn"},
		domains: []string{"wetransfer.com", "box.com", "mediafire.com", "gofile.io", "transfer.sh", "file.io"}},

	{ID: "teamviewer", Name: "TeamViewer", Category: "remote", lists: []string{"teamviewer"}},
	{ID: "anydesk", Name: "AnyDesk", Category: "remote", domains: []string{"anydesk.com"}},
	{ID: "rustdesk", Name: "RustDesk", Category: "remote", domains: []string{"rustdesk.com"}},
	{ID: "chrome-remote", Name: "Chrome 遠端桌面", Category: "remote", domains: []string{"remotedesktop.google.com", "remotedesktop-pa.googleapis.com"}},
	{ID: "remote-other", Name: "其他遠端控制", Category: "remote", lists: []string{"category-remote-control"},
		domains: []string{"splashtop.com", "logmein.com", "gotomypc.com", "screenconnect.com", "parsec.app", "dwservice.net"}},
	{ID: "rdp", Name: "RDP 遠端桌面", Category: "remote"},
	{ID: "vnc", Name: "VNC", Category: "remote"},
	{ID: "ssh", Name: "SSH", Category: "remote"},
	{ID: "telnet", Name: "Telnet", Category: "remote"},

	{ID: "doh", Name: "加密 DNS（DoH、DoT）", Category: "vpn", lists: []string{"category-doh"}},
	{ID: "ech", Name: "隱藏網域的加密連線（ECH）", Category: "vpn", domains: []string{"cloudflare-ech.com"}},
	{ID: "tor", Name: "Tor", Category: "vpn", domains: []string{"torproject.org", "torproject.net"}},
	{ID: "tunnel", Name: "穿透隧道", Category: "vpn", lists: []string{"category-proxy-tunnels", "tailscale", "ngrok"}},
	{ID: "vpn-service", Name: "VPN 服務商", Category: "vpn", lists: []string{"category-vpnservices"}},
	{ID: "anticensorship", Name: "翻牆工具", Category: "vpn", lists: []string{"category-anticensorship"}},
	{ID: "wireguard", Name: "WireGuard", Category: "vpn"},
	{ID: "openvpn", Name: "OpenVPN", Category: "vpn"},
	{ID: "ipsec", Name: "IPsec", Category: "vpn"},
	{ID: "socks", Name: "SOCKS 代理", Category: "vpn"},
	{ID: "http-proxy", Name: "HTTP 代理", Category: "vpn"},

	{ID: "bittorrent", Name: "BitTorrent", Category: "p2p", lists: []string{"category-public-tracker", "category-pt"}},
	{ID: "xunlei", Name: "迅雷", Category: "p2p", lists: []string{"xunlei"}},

	{ID: "mining", Name: "挖礦程式", Category: "crypto"},
	{ID: "crypto", Name: "加密貨幣網站", Category: "crypto", lists: []string{"category-cryptocurrency"}},
	{ID: "adult", Name: "成人網站", Category: "adult", lists: []string{"category-porn"}},
	{ID: "ads", Name: "廣告與追蹤", Category: "ads", lists: []string{"category-ads-all"}},

	{ID: "shopee", Name: "蝦皮購物", Category: "shop", lists: []string{"shopee"}},
	{ID: "momo", Name: "momo 購物", Category: "shop", lists: []string{"momo"}},
	{ID: "pchome", Name: "PChome", Category: "shop", lists: []string{"pchome"}},
	{ID: "ruten", Name: "露天市集", Category: "shop", lists: []string{"ruten"}},
	{ID: "shop-other", Name: "其他購物網站", Category: "shop", lists: []string{"category-ecommerce"}},

	{ID: "bank-tw", Name: "台灣金融機構", Category: "finance", domains: []string{
		"bot.com.tw", "landbank.com.tw", "tcb-bank.com.tw", "firstbank.com.tw", "hncb.com.tw", "chb.com.tw", "scsb.com.tw", "fubon.com",
		"taipeifubon.com.tw", "cathaybk.com.tw", "cathayholdings.com", "megabank.com.tw", "tbb.com.tw", "sc.com", "tcbbank.com.tw", "ktb.com.tw", "ubot.com.tw",
		"feib.com.tw", "yuantabank.com.tw", "yuanta.com.tw", "bank.sinopac.com", "sinopac.com", "esunbank.com", "esunbank.com.tw", "kgibank.com.tw", "kgi.com.tw",
		"dbs.com.tw", "taishinbank.com.tw", "ctbcbank.com", "linebank.com.tw", "nextbank.com.tw", "rakuten-bank.com.tw", "post.gov.tw", "twse.com.tw", "tdcc.com.tw", "fisc.com.tw"}},
	{ID: "finance", Name: "其他金融服務", Category: "finance", lists: []string{"category-finance", "paypal"}},

	{ID: "teams", Name: "Microsoft Teams", Category: "work", domains: []string{"teams.microsoft.com", "teams.live.com", "teams.cloud.microsoft", "skype.com", "lync.com"}},
	{ID: "zoom", Name: "Zoom", Category: "work", lists: []string{"zoom"}},
	{ID: "webex", Name: "Webex", Category: "work", lists: []string{"webex"}},
	{ID: "slack", Name: "Slack", Category: "work", lists: []string{"slack"}},
	{ID: "gmail", Name: "Gmail", Category: "work", domains: []string{"mail.google.com", "gmail.com"}},
	{ID: "outlook", Name: "Outlook", Category: "work", domains: []string{"outlook.com", "outlook.office.com", "outlook.office365.com", "outlook.live.com", "outlook.cloud.microsoft"}},
	{ID: "notion", Name: "Notion", Category: "work", lists: []string{"notion"}},
	{ID: "github", Name: "GitHub", Category: "work", lists: []string{"github"}},
	{ID: "gitlab", Name: "GitLab", Category: "work", lists: []string{"gitlab"}},

	{ID: "apple", Name: "Apple 服務", Category: "system", lists: []string{"apple"}},
	{ID: "microsoft", Name: "Microsoft 服務", Category: "system", lists: []string{"microsoft"}},
	{ID: "gplay", Name: "Google Play", Category: "system", lists: []string{"google-play"}},
	{ID: "google", Name: "Google 服務", Category: "system", lists: []string{"google"}},
	{ID: "amazon", Name: "Amazon 與 AWS", Category: "system", lists: []string{"amazon"}},
	{ID: "cloudflare", Name: "Cloudflare", Category: "system", lists: []string{"cloudflare"}},

	{ID: appTLS, Name: "其他加密網站（TLS）", Category: "protocol"},
	{ID: appHTTP, Name: "其他未加密網站（HTTP）", Category: "protocol"},
	{ID: appQUIC, Name: "QUIC／HTTP3", Category: "protocol"},
	{ID: "dtls", Name: "DTLS", Category: "protocol"},
	{ID: "dns", Name: "DNS", Category: "protocol"},
	{ID: "smtp", Name: "SMTP 寄信", Category: "protocol"},
	{ID: "imap", Name: "IMAP 收信", Category: "protocol"},
	{ID: "pop3", Name: "POP3 收信", Category: "protocol"},
	{ID: "ftp", Name: "FTP", Category: "protocol"},
	{ID: "smb", Name: "SMB 檔案分享", Category: "protocol"},
	{ID: "mysql", Name: "MySQL", Category: "protocol"},
	{ID: "postgres", Name: "PostgreSQL", Category: "protocol"},
	{ID: "mqtt", Name: "MQTT", Category: "protocol"},
	{ID: "sip", Name: "SIP 網路電話", Category: "protocol"},
	{ID: "stun", Name: "STUN 語音與視訊", Category: "protocol"},
	{ID: "ntp", Name: "NTP 校時", Category: "protocol"},
	{ID: appUnknown, Name: "無法辨識", Category: "protocol"},
}

//go:embed domains.txt
var builtinDomains []byte

// Catalog 是由網域查應用的索引。建立後不再變動，可同時讀取。
type Catalog struct {
	suffix  map[string]int16
	exact   map[string]int16
	domains int
}

// appIndex 是應用代號到索引的對照。
var appIndex = func() map[string]int16 {
	m := make(map[string]int16, len(apps))
	for i, a := range apps {
		if _, dup := m[a.ID]; dup {
			panic("應用代號重複：" + a.ID)
		}
		m[a.ID] = int16(i)
	}
	return m
}()

// Lists 回傳目錄用到的所有網域清單名稱，供產生內附資料時使用。
func Lists() map[string]bool {
	out := map[string]bool{}
	for _, a := range apps {
		for _, l := range a.lists {
			out[l] = true
		}
	}
	return out
}

// ParseLists 解析 domain-list-community 的純文字格式，只保留 want 內的清單。
// 只接受預期的行格式與合法的網域；其他類型（正規表示式、關鍵字）略過不用。
func ParseLists(b []byte, want map[string]bool) (map[string][]string, error) {
	out := map[string][]string{}
	name := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if n, ok := strings.CutPrefix(line, "- name: "); ok {
			name = strings.Trim(n, `"`)
			continue
		}
		rule, ok := strings.CutPrefix(line, `- "`)
		if !ok || !want[name] {
			continue
		}
		rule = strings.TrimSuffix(rule, `"`)
		kind, rest, _ := strings.Cut(rule, ":")
		if kind != "domain" && kind != "full" {
			continue
		}
		host, _, _ := strings.Cut(rest, ":") // 冒號之後是屬性標記，用不到
		if host = CleanHost(host); host == "" || !strings.Contains(host, ".") {
			continue // 不接受整個頂層網域，避免一筆資料就影響大量網站
		}
		out[name] = append(out[name], kind+":"+host)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("應用特徵格式不正確：%w", err)
	}
	return out, nil
}

// minCoverage 是新資料至少要涵蓋的清單比例；上游格式改變或內容殘缺時拒絕採用。
const minCoverage = 0.9

// NewCatalog 由網域資料建立索引。
func NewCatalog(b []byte) (*Catalog, error) {
	want := Lists()
	lists, err := ParseLists(b, want)
	if err != nil {
		return nil, err
	}
	if float64(len(lists)) < minCoverage*float64(len(want)) {
		return nil, fmt.Errorf("應用特徵不完整：需要 %d 份清單，只有 %d 份", len(want), len(lists))
	}
	c := &Catalog{suffix: map[string]int16{}, exact: map[string]int16{}}
	add := func(m map[string]int16, host string, i int) {
		if _, ok := m[host]; !ok { // 排在前面的應用優先
			m[host] = int16(i)
			c.domains++
		}
	}
	for i, a := range apps {
		for _, d := range a.domains {
			add(c.suffix, d, i)
		}
	}
	for i, a := range apps {
		for _, l := range a.lists {
			for _, r := range lists[l] {
				kind, host, _ := strings.Cut(r, ":")
				if kind == "full" {
					add(c.exact, host, i)
				} else {
					add(c.suffix, host, i)
				}
			}
		}
	}
	return c, nil
}

// Builtin 以執行檔內附的資料建立索引。
func Builtin() (*Catalog, error) { return NewCatalog(builtinDomains) }

// Lookup 找出網域所屬的應用，以最長的相符網域為準。
func (c *Catalog) Lookup(host string) (int16, bool) {
	if i, ok := c.exact[host]; ok {
		return i, true
	}
	for h := host; h != ""; {
		if i, ok := c.suffix[h]; ok {
			return i, true
		}
		_, rest, ok := strings.Cut(h, ".")
		if !ok {
			break
		}
		h = rest
	}
	return 0, false
}

// CleanHost 正規化主機名稱；含有不合法字元時回傳空字串。
func CleanHost(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 253 {
		return ""
	}
	label := 0
	for i := range len(s) {
		switch c := s[i]; {
		case c == '.':
			if label == 0 {
				return ""
			}
			label = 0
			continue
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return ""
		}
		if label++; label > 63 {
			return ""
		}
	}
	if label == 0 {
		return ""
	}
	return s
}

// errUnknownApp 代表規則引用了不存在的應用。
var errUnknownApp = errors.New("不認得的應用或分類")

// Set 是一組應用，可由應用代號、「cat:分類」或「all」組成。
type Set struct{ bits [4]uint64 }

// NewSet 由代號建立集合；有任何不認得的代號就回傳錯誤，避免規則默默失效。
func NewSet(ids []string) (Set, error) {
	var s Set
	for _, id := range ids {
		if id == "all" {
			for i := range apps {
				s.add(int16(i))
			}
			continue
		}
		if cat, ok := strings.CutPrefix(id, "cat:"); ok {
			found := false
			for i, a := range apps {
				if a.Category == cat {
					s.add(int16(i))
					found = true
				}
			}
			if !found {
				return s, fmt.Errorf("%w：%q", errUnknownApp, id)
			}
			continue
		}
		i, ok := appIndex[id]
		if !ok {
			return s, fmt.Errorf("%w：%q", errUnknownApp, id)
		}
		s.add(i)
	}
	return s, nil
}

// add 加入一個應用。
func (s *Set) add(i int16) { s.bits[i>>6] |= 1 << (i & 63) }

// Has 判斷應用是否在集合內。
func (s Set) Has(i int16) bool { return s.bits[i>>6]&(1<<(i&63)) != 0 }
