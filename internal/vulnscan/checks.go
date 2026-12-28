package vulnscan

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// 危險設定的說明。每一項都是實際連線確認過才會回報。
var (
	fTelnet = Finding{ID: "telnet", Level: High, Title: "使用未加密的 Telnet",
		Detail: "帳號、密碼與所有操作都以明文傳送，同一網路上的人可以直接看到。", Advice: "停用 Telnet，改用 SSH。設備不支援 SSH 時，請限制只有管理網段能連入。"}
	fFTP = Finding{ID: "ftp", Level: Medium, Title: "FTP 沒有加密",
		Detail: "伺服器不接受 TLS，帳號與檔案內容以明文傳送。", Advice: "改用 SFTP，或在伺服器啟用 FTPS。"}
	fAnonFTP = Finding{ID: "ftp-anonymous", Level: High, Title: "FTP 允許匿名登入",
		Detail: "不需要帳號就能登入。", Advice: "若不是刻意公開的檔案，請關閉匿名登入，並檢查目錄內是否有機密或可寫入的位置。"}
	fRedis = Finding{ID: "redis-open", Level: Critical, Title: "Redis 不需密碼就能使用",
		Detail: "任何連得到的人都能讀寫資料，也常被用來取得主機控制權。", Advice: "設定 requirepass 或 ACL，並限制只有應用程式主機能連入。"}
	fMemcached = Finding{ID: "memcached-open", Level: High, Title: "Memcached 可直接存取",
		Detail: "任何連得到的人都能讀寫快取；開放 UDP 時還會被用來發動放大攻擊。", Advice: "只監聽內部位址、關閉 UDP，並以防火牆限制來源。"}
	fMongo = Finding{ID: "mongodb-open", Level: Critical, Title: "MongoDB 不需登入就能讀取",
		Detail: "已確認不需帳號就能列出資料庫。", Advice: "啟用 security.authorization、建立帳號，並限制可以連入的來源。"}
	fElastic = Finding{ID: "elasticsearch-open", Level: High, Title: "Elasticsearch 不需登入就能使用",
		Detail: "已確認不需帳號就能查詢。", Advice: "啟用內建的安全功能與帳號，並限制可以連入的來源。"}
	fDocker = Finding{ID: "docker-open", Level: Critical, Title: "Docker API 沒有驗證",
		Detail: "任何連得到的人都能建立容器，等同取得主機的最高權限。", Advice: "立刻關閉 TCP 監聽，或改用需要用戶端憑證的 TLS 連線；並檢查是否有不明的容器。"}
	fEtcd = Finding{ID: "etcd-open", Level: Critical, Title: "etcd 不需登入就能讀取",
		Detail: "etcd 通常存有 Kubernetes 的所有機密。", Advice: "啟用用戶端憑證驗證，並限制只有控制平面能連入。"}
	fKubelet = Finding{ID: "kubelet-open", Level: Critical, Title: "Kubelet 允許匿名存取",
		Detail: "已確認不需登入就能列出容器，通常也能在容器內執行指令。", Advice: "設定 authentication.anonymous.enabled: false 與 authorization.mode: Webhook。"}
	fADB = Finding{ID: "adb-open", Level: Critical, Title: "Android 除錯介面（ADB）沒有驗證",
		Detail: "任何連得到的人都能完全控制這台設備。", Advice: "在設備上關閉網路除錯。"}
	fSmartInstall = Finding{ID: "smart-install", Level: High, Title: "Cisco Smart Install 已啟用",
		Detail: "這個功能沒有驗證機制，可以被用來竊取或替換交換器的設定，CVE-2018-0171 也經由它攻擊。", Advice: "在設備執行 no vstack，並更新 IOS。"}
	fVNC = Finding{ID: "vnc-open", Level: Critical, Title: "VNC 不需密碼就能連線",
		Detail: "任何連得到的人都能操作這台主機的畫面。", Advice: "設定密碼，並改為只能經由堡壘機或 VPN 連入。"}
	fRDP = Finding{ID: "rdp-nla", Level: Medium, Title: "遠端桌面沒有要求網路層級驗證（NLA）",
		Detail: "未登入的人就能進到登入畫面，增加被漏洞攻擊與暴力破解的機會。", Advice: "在系統內容的「遠端」設定勾選「僅允許執行含有網路層級驗證之遠端桌面的電腦連線」。"}
	fSMB1 = Finding{ID: "smb1", Level: High, Title: "仍接受 SMBv1",
		Detail: "SMBv1 已淘汰，WannaCry 等勒索軟體就是經由它的漏洞（MS17-010）擴散。這裡只確認協定有啟用，沒有測試漏洞本身。", Advice: "停用 SMBv1，並確認已安裝 MS17-010 更新。"}
	fSNMP = Finding{ID: "snmp-default", Level: High, Title: "SNMP 使用預設的社群名稱",
		Detail: "以 public 或 private 就能讀取設備資訊；若 private 具有寫入權限，還能修改設定。", Advice: "改用 SNMPv3，或更換社群名稱並限制可以查詢的來源。"}
	fPlainLogin = Finding{ID: "http-login", Level: Medium, Title: "登入頁面沒有加密",
		Detail: "以 HTTP 傳送密碼，同一網路上的人可以直接看到。", Advice: "啟用 HTTPS，並把 HTTP 轉到 HTTPS。"}
)

// add 加入一項弱點；同一服務的同一種弱點只留一筆。
func (s *Service) add(f Finding) {
	if slices.ContainsFunc(s.Issues, func(x Finding) bool { return x.ID == f.ID }) {
		return
	}
	f.Port, f.Proto, f.Confirmed, f.CVEs = s.Port, s.Proto, true, []Ref{}
	s.Issues = append(s.Issues, f)
}

// inspectTLS 檢查憑證與協定版本；對方不是 TLS 時回傳 false。
func (p *prober) inspectTLS(ctx context.Context, s *Service) bool {
	st, err := p.handshake(ctx, s.Port, legacyTLS(0))
	if err != nil || len(st.PeerCertificates) == 0 {
		return false
	}
	p.checkCert(s, st.PeerCertificates[0])
	old := st
	if st.Version > tls.VersionTLS11 {
		if old, err = p.handshake(ctx, s.Port, legacyTLS(tls.VersionTLS11)); err != nil {
			return true
		}
	}
	s.add(Finding{ID: "tls-old", Level: Medium, Title: "接受過時的加密協定",
		Detail: "已確認可以用 " + tls.VersionName(old.Version) + " 連線。TLS 1.0 與 1.1 已停用多年，加密強度不足。", Advice: "把最低版本改為 TLS 1.2；設備不支援時請更新韌體。"})
	return true
}

// checkCert 檢查憑證是否到期、金鑰或簽章是否過弱。
func (p *prober) checkCert(s *Service, c *x509.Certificate) {
	name := clean(cmp.Or(c.Subject.CommonName, strings.Join(c.DNSNames, ", ")), 100)
	day := c.NotAfter.Local().Format(time.DateOnly)
	switch left := c.NotAfter.Sub(p.now); {
	case left < 0:
		s.add(Finding{ID: "cert-expired", Level: Medium, Title: "HTTPS 憑證已過期", Detail: fmt.Sprintf("憑證 %s 已在 %s 到期。使用者習慣略過警告後，就無法察覺連線遭到攔截。", name, day), Advice: "更換憑證；可以使用「HTTPS 憑證」頁面的自動申請。"})
	case left < 14*24*time.Hour:
		s.add(Finding{ID: "cert-expiring", Level: Low, Title: "HTTPS 憑證即將到期", Detail: fmt.Sprintf("憑證 %s 將在 %s 到期。", name, day), Advice: "儘快更換憑證，並確認自動續期是否正常。"})
	}
	weak := ""
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 {
			weak = fmt.Sprintf("RSA 金鑰只有 %d 位元", n)
		}
	case *ecdsa.PublicKey:
		if n := k.Curve.Params().BitSize; n < 224 {
			weak = fmt.Sprintf("ECDSA 金鑰只有 %d 位元", n)
		}
	}
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		weak = strings.TrimPrefix(weak+"，使用過時的簽章演算法 "+c.SignatureAlgorithm.String(), "，")
	}
	if weak != "" {
		s.add(Finding{ID: "cert-weak", Level: Medium, Title: "憑證的加密強度不足", Detail: weak + "，可能遭到偽造。", Advice: "重新產生憑證，使用 RSA 2048 位元以上或 ECDSA P-256。"})
	}
}

// weakSSH 是已經不安全的 SSH 演算法。
var weakSSH = []string{"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "ssh-dss", "arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc", "des-cbc", "none", "hmac-md5", "hmac-md5-96"}

// checkSSH 讀取伺服器提供的演算法清單，不嘗試登入。
func (p *prober) checkSSH(ctx context.Context, s *Service) {
	if v, _, _ := strings.Cut(strings.TrimPrefix(s.Banner, "SSH-"), "-"); strings.HasPrefix(v, "1.") {
		s.add(Finding{ID: "ssh1", Level: High, Title: "接受 SSH 第 1 版", Detail: "第 1 版的加密可以被破解。", Advice: "設定為只接受第 2 版，例如 Cisco 的 ip ssh version 2。"})
	}
	c, err := p.dial(ctx, "tcp", netip.AddrPortFrom(p.addr, uint16(s.Port)))
	if err != nil {
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(ioWait))
	if _, err := io.WriteString(c, "SSH-2.0-scrubd_vulnscan\r\n"); err != nil {
		return
	}
	b := make([]byte, 16<<10)
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if weak, done := sshAlgorithms(b[:n]); done {
			if len(weak) > 0 {
				s.add(Finding{ID: "ssh-weak", Level: Low, Title: "SSH 提供過時的加密演算法", Detail: "仍接受 " + strings.Join(weak, "、") + "。",
					Advice: "在 SSH 設定移除這些演算法；設備無法設定時請更新韌體。"})
			}
			return
		}
		if err != nil {
			return
		}
	}
}

// sshAlgorithms 解析說明行之後的 KEXINIT 封包，回傳其中不安全的演算法；資料還不完整時 done 為 false。
func sshAlgorithms(b []byte) (weak []string, done bool) {
	i := strings.Index(string(b), "SSH-")
	if i < 0 {
		return nil, false
	}
	j := strings.IndexByte(string(b[i:]), '\n')
	if j < 0 {
		return nil, false
	}
	b = b[i+j+1:]
	if len(b) < 6 {
		return nil, false
	}
	n, pad := binary.BigEndian.Uint32(b), int(b[4])
	if n < 18 || n > 15<<10 || b[5] != 20 { // 20 是 KEXINIT
		return nil, true
	}
	if len(b) < int(n)+4 {
		return nil, false
	}
	end := int(n) + 4 - pad
	if end < 22 {
		return nil, true
	}
	b = b[22:end] // 長度、填充長度、類型與 16 位元組亂數之後是演算法清單
	for range 8 {
		if len(b) < 4 {
			break
		}
		k := int(binary.BigEndian.Uint32(b))
		if k < 0 || k > len(b)-4 {
			break
		}
		for a := range strings.SplitSeq(string(b[4:4+k]), ",") {
			a, _, _ = strings.Cut(a, "@")
			if a != "none" && slices.Contains(weakSSH, a) && !slices.Contains(weak, a) {
				weak = append(weak, a)
			}
		}
		b = b[4+k:]
	}
	return weak, true
}

// maxRefs 是每項弱點保留的漏洞筆數；其餘只計入總數。
const maxRefs = 50

// matchCVEs 由辨識出的版本找出已知漏洞，一項產品合併成一項弱點。
func matchCVEs(db *DB, kev func(string) bool, s Service) []Finding {
	var out []Finding
	for _, p := range s.Products {
		refs := db.Lookup(p.ID, p.Version)
		if len(refs) == 0 {
			continue
		}
		for i := range refs {
			refs[i].KEV = refs[i].KEV || kev(refs[i].CVE)
		}
		slices.SortFunc(refs, func(a, b Ref) int {
			return cmp.Or(flag(a.Cond)-flag(b.Cond), flag(b.KEV)-flag(a.KEV), cmp.Compare(b.Score, a.Score), cmp.Compare(b.CVE, a.CVE))
		})
		f := Finding{ID: "cve-" + p.ID, Port: s.Port, Proto: s.Proto, Total: len(refs), Level: cveLevel(refs, p.Distro),
			Title:  fmt.Sprintf("%s %s 有 %d 個已知漏洞", p.Name, p.Version, len(refs)),
			Detail: "依設備回報的版本推定，沒有實際測試漏洞。",
			Advice: "查閱廠商公告並更新到已修補的版本；無法立即更新時，請限制可以連入的來源。"}
		if n := count(refs, func(r Ref) bool { return r.KEV }); n > 0 {
			f.Detail += fmt.Sprintf("其中 %d 個已知遭到駭客利用，請優先處理。", n)
		}
		if n := count(refs, func(r Ref) bool { return r.Cond }); n > 0 {
			f.Detail += fmt.Sprintf("其中 %d 個只影響特定平台或設定。", n)
		}
		if p.Distro {
			f.Detail += "這是 Linux 發行版提供的套件，修補後版本號通常不變，實際上可能已經修補。"
			f.Advice = "先用系統的套件工具確認是否有安全性更新（例如 apt list --upgradable 或 dnf updateinfo list），都已更新時可以標記為接受。"
		}
		f.CVEs = refs[:min(len(refs), maxRefs)]
		out = append(out, f)
	}
	return out
}

// flag 把布林值轉成數字，供排序使用。
func flag(b bool) int {
	if b {
		return 1
	}
	return 0
}

// count 計算符合條件的筆數。
func count(refs []Ref, ok func(Ref) bool) int {
	n := 0
	for _, r := range refs {
		n += flag(ok(r))
	}
	return n
}

// cveLevel 由最嚴重的漏洞決定等級。需要特定條件的漏洞與發行版套件的可信度較低，因此降級。
func cveLevel(refs []Ref, distro bool) string {
	best := 3
	for _, r := range refs {
		n := 2
		switch {
		case r.KEV:
			n = 0
		case r.Score >= 9:
			n = 1
		case r.Score > 0 && r.Score < 4:
			n = 3
		}
		if r.Cond {
			n++
		}
		best = min(best, n)
	}
	if distro {
		best = min(best+1, 3)
	}
	return []string{Critical, High, Medium, Low}[best]
}
