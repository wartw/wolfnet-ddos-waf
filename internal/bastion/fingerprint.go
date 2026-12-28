package bastion

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// RDPFingerprint 連上 RDP 主機並取得憑證的 SHA-256 與 SHA-1 指紋。
// 這一步無法判斷對方真偽，所以必須由管理者在目標主機上核對。
func RDPFingerprint(addr string) (s256, s1 string, err error) {
	c, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dialTimeout))
	// X.224 連線要求，後 8 個位元組表示支援 TLS 與 NLA（MS-RDPBCGR 2.2.1.1）。
	if _, err := c.Write([]byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}); err != nil {
		return "", "", err
	}
	reply := make([]byte, 19)
	if _, err := io.ReadFull(c, reply); err != nil {
		return "", "", fmt.Errorf("對方不是支援 TLS 的 RDP 主機：%w", err)
	}
	if !bytes.Equal(reply[:4], []byte{3, 0, 0, 19}) || reply[11] != 2 {
		return "", "", errors.New("對方不是支援 TLS 的 RDP 主機")
	}
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true}) // 目的就是取得尚未信任的憑證
	if err := t.Handshake(); err != nil {
		return "", "", err
	}
	raw := t.ConnectionState().PeerCertificates[0].Raw
	a, b := sha256.Sum256(raw), sha1.Sum(raw)
	return colonHex(a[:]), colonHex(b[:]), nil
}

// colonHex 輸出以冒號分隔的十六進位文字。
func colonHex(b []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% x", b), " ", ":")
}

// SSHHostKey 讀取 SSH 主機目前出示的公鑰與指紋；不會嘗試登入。
func SSHHostKey(addr string) (line, finger string, err error) {
	var got ssh.PublicKey
	seen := errors.New("已取得公鑰")
	c, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return "", "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dialTimeout))
	_, _, _, err = ssh.NewClientConn(c, addr, &ssh.ClientConfig{User: "scrubd", HostKeyAlgorithms: []string{
		// 與實際連線時相同，優先使用 Ed25519。
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { got = k; return seen }})
	if got == nil {
		return "", "", fmt.Errorf("對方不是可用的 SSH 主機：%w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got))), ssh.FingerprintSHA256(got), nil
}
