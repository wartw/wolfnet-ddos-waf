package bastion

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const dialTimeout = 10 * time.Second

// ptyRequest 是用戶端要求終端機的內容（RFC 4254 6.2）。
type ptyRequest struct {
	Term          string
	Width, Height uint32
	PxW, PxH      uint32
	Modes         string
}

// windowChange 是終端機大小改變的內容（RFC 4254 6.7）。
type windowChange struct{ Width, Height, PxW, PxH uint32 }

// idleTimer 在一段時間沒有資料時執行動作。
type idleTimer struct {
	t *time.Timer
	d time.Duration
}

// newIdle 建立閒置計時器。
func newIdle(d time.Duration, fn func()) *idleTimer {
	return &idleTimer{time.AfterFunc(d, fn), d}
}

// Write 讓計時器可接在資料流旁邊；有資料就重新計時。
func (i *idleTimer) Write(p []byte) (int, error) {
	i.t.Reset(i.d)
	return len(p), nil
}

// handleSession 處理互動或單一指令的連線要求。
func (s *Server) handleSession(ctx context.Context, nc ssh.NewChannel, u *user, src netip.Addr) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	var pty *ptyRequest
	wait := time.NewTimer(30 * time.Second) // 開了通道卻遲遲不提出要求者，逾時關閉
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
			return
		case r, ok := <-reqs:
			if !ok {
				return
			}
			switch r.Type {
			case "pty-req":
				var p ptyRequest
				valid := ssh.Unmarshal(r.Payload, &p) == nil && len(p.Term) <= 64
				if valid {
					pty = &p
				}
				r.Reply(valid, nil)
			case "shell":
				r.Reply(true, nil)
				name, err := s.menu(ch, u, pty != nil)
				if err != nil {
					exit(ch, 1)
					return
				}
				s.relay(ctx, ch, reqs, u, src, name, "", pty)
				return
			case "exec":
				var p struct{ Command string }
				if ssh.Unmarshal(r.Payload, &p) != nil || len(p.Command) > 8192 {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				name, cmd, _ := strings.Cut(strings.TrimSpace(p.Command), " ")
				s.relay(ctx, ch, reqs, u, src, name, strings.TrimSpace(cmd), pty)
				return
			default: // env、subsystem（sftp）、agent 轉送等一律拒絕
				r.Reply(false, nil)
			}
		}
	}
}

// exit 回報結束代碼。
func exit(ch ssh.Channel, code uint32) {
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
}

// menu 顯示可用目標並讀取選擇。
func (s *Server) menu(ch ssh.Channel, u *user, echo bool) (string, error) {
	var names []string
	for _, n := range s.permitted(u) {
		if t := s.dir.Load().targets[n]; t != nil && t.Protocol == "ssh" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		fmt.Fprint(ch, "沒有可登入的 SSH 目標\r\n")
		return "", errors.New("無可用目標")
	}
	fmt.Fprintf(ch, "%s，你好。所有操作都會錄影%s。\r\n\r\n", u.name, map[bool]string{true: "，包含鍵盤輸入的內容"}[s.recordKeys()])
	for i, n := range names {
		fmt.Fprintf(ch, "  %d) %s\r\n", i+1, n)
	}
	fmt.Fprint(ch, "\r\n請輸入編號或名稱: ")
	timeout := time.AfterFunc(time.Minute, func() { ch.Close() })
	defer timeout.Stop()
	line, err := readLine(ch, echo)
	if err != nil {
		return "", err
	}
	if i, err := strconv.Atoi(line); err == nil && i >= 1 && i <= len(names) {
		return names[i-1], nil
	}
	return line, nil
}

// readLine 逐位元組讀取一行，不多讀，確保後續輸入完整交給目標主機。
func readLine(rw io.ReadWriter, echo bool) (string, error) {
	var line []byte
	b := make([]byte, 1)
	for {
		if _, err := io.ReadFull(rw, b); err != nil {
			return "", err
		}
		switch c := b[0]; {
		case c == '\r' || c == '\n':
			if echo {
				io.WriteString(rw, "\r\n")
			}
			return strings.TrimSpace(string(line)), nil
		case c == 3 || c == 4: // Ctrl-C、Ctrl-D
			return "", io.EOF
		case c == 127 || c == 8:
			if len(line) > 0 {
				line = line[:len(line)-1]
				if echo {
					io.WriteString(rw, "\b \b")
				}
			}
		case c >= 0x20 && c < 0x7f && len(line) < 64:
			line = append(line, c)
			if echo {
				rw.Write(b)
			}
		}
	}
}

// dial 以堡壘機保管的金鑰登入目標，並核對目標的主機金鑰。
func (t *target) dial(ctx context.Context) (*ssh.Client, error) {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", t.Address)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(dialTimeout))
	conn, chans, reqs, err := ssh.NewClientConn(c, t.Address, &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(t.signer)},
		HostKeyCallback:   ssh.FixedHostKey(t.hostKey),
		HostKeyAlgorithms: hostKeyAlgorithms(t.hostKey),
	})
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), nil
}

// hostKeyAlgorithms 依已知的主機金鑰決定協商方式；RSA 金鑰只接受 SHA-2 簽章。
func hostKeyAlgorithms(k ssh.PublicKey) []string {
	if k.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{k.Type()}
}

// relay 連上目標並在兩端之間轉送，輸出同時寫入錄影。
func (s *Server) relay(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, u *user, src netip.Addr, name, cmd string, pty *ptyRequest) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fail := func(msg string) {
		fmt.Fprintf(ch.Stderr(), "%s\r\n", msg)
		exit(ch, 1)
	}
	t, err := s.lookup(u, name)
	if err != nil {
		fail(err.Error())
		return
	}
	if t.Protocol != "ssh" {
		fail("這個目標不是 SSH 主機；RDP 請使用網頁入口")
		return
	}
	sess, done, err := s.open(u, t, "ssh", src, cmd, cancel)
	if err != nil {
		fail(err.Error())
		return
	}
	defer done()
	var w, h uint32
	if pty != nil {
		w, h = pty.Width, pty.Height
	}
	rec, err := newRecorder(s.recDir, sess, w, h)
	if err != nil {
		s.events.Add("alert", "bastion", "無法錄影，拒絕連線：%v", err)
		fail("系統無法錄影，已拒絕連線")
		return
	}
	defer func() {
		if err := rec.Close(); err != nil {
			s.events.Add("alert", "bastion", "工作階段 %s 錄影不完整：%v", sess.ID, err)
		}
	}()
	client, err := t.dial(ctx)
	if err != nil {
		s.events.Add("warn", "bastion", "無法連線到 %s：%v", t.Name, err)
		fail("無法連線到目標主機")
		return
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close(); ch.Close() })
	defer stop()
	remote, err := client.NewSession()
	if err != nil {
		fail("無法開啟目標的工作階段")
		return
	}
	defer remote.Close()
	if pty != nil {
		if err := remote.RequestPty(pty.Term, int(pty.Height), int(pty.Width), parseModes(pty.Modes)); err != nil {
			fail("目標主機拒絕提供終端機")
			return
		}
	}
	idle := newIdle(s.cfg.IdleTimeout, cancel)
	defer idle.t.Stop()
	// 先錄影再送給使用者：錄影失敗時 MultiWriter 會中止，畫面也不會繼續輸出。
	remote.Stdout = io.MultiWriter(rec, idle, ch)
	remote.Stderr = io.MultiWriter(rec, idle, ch.Stderr())
	stdin, err := remote.StdinPipe()
	if err != nil {
		fail("無法開啟目標的工作階段")
		return
	}
	go func() {
		dst := []io.Writer{stdin, idle}
		if s.recordKeys() { // 先記錄再送出，記錄失敗就不會送到目標
			dst = append([]io.Writer{inputRecorder{rec}}, dst...)
		}
		io.Copy(io.MultiWriter(dst...), ch)
		stdin.Close()
	}()
	go func() {
		for r := range reqs {
			ok := false
			switch r.Type {
			case "window-change":
				var p windowChange
				if ok = ssh.Unmarshal(r.Payload, &p) == nil; ok {
					rec.resize(p.Width, p.Height)
					remote.WindowChange(int(p.Height), int(p.Width))
				}
			case "signal":
				var p struct{ Signal string }
				if ok = ssh.Unmarshal(r.Payload, &p) == nil; ok {
					remote.Signal(ssh.Signal(p.Signal))
				}
			}
			if r.WantReply {
				r.Reply(ok, nil)
			}
		}
		cancel() // 使用者端已關閉
	}()
	if cmd == "" {
		err = remote.Shell()
	} else {
		err = remote.Start(cmd)
	}
	if err != nil {
		fail("目標主機拒絕執行")
		return
	}
	err = remote.Wait()
	code := uint32(0)
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		code = uint32(ee.ExitStatus())
	} else if err != nil {
		code = 255
	}
	exit(ch, code)
}

// parseModes 解析終端機模式（RFC 4254 第 8 節），讓目標主機的終端行為與使用者一致。
func parseModes(s string) ssh.TerminalModes {
	m := ssh.TerminalModes{}
	for b := []byte(s); len(b) >= 5 && b[0] != 0 && b[0] < 160; b = b[5:] {
		m[b[0]] = uint32(b[1])<<24 | uint32(b[2])<<16 | uint32(b[3])<<8 | uint32(b[4])
	}
	return m
}

// handleForward 處理 ssh -L 轉送。目的地必須是授權目標，不能連到任意主機。
func (s *Server) handleForward(ctx context.Context, nc ssh.NewChannel, u *user, src netip.Addr) {
	var p struct {
		Host  string
		Port  uint32
		OHost string
		OPort uint32
	}
	if ssh.Unmarshal(nc.ExtraData(), &p) != nil {
		nc.Reject(ssh.ConnectionFailed, "要求格式錯誤")
		return
	}
	t := s.forwardTarget(u, p.Host, p.Port)
	if t == nil {
		nc.Reject(ssh.Prohibited, "未授權的轉送目的地")
		return
	}
	d := net.Dialer{Timeout: dialTimeout}
	remote, err := d.DialContext(ctx, "tcp", t.Address)
	if err != nil {
		s.events.Add("warn", "bastion", "無法連線到 %s：%v", t.Name, err)
		nc.Reject(ssh.ConnectionFailed, "無法連線到目標主機")
		return
	}
	defer remote.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	_, done, err := s.open(u, t, "forward", src, "", cancel)
	if err != nil {
		nc.Reject(ssh.Prohibited, err.Error())
		return
	}
	defer done()
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	stop := context.AfterFunc(ctx, func() { remote.Close(); ch.Close() })
	defer stop()
	idle := newIdle(s.cfg.IdleTimeout, cancel)
	defer idle.t.Stop()
	var ended atomic.Int32
	finished := make(chan struct{})
	pump := func(dst io.Writer, from io.Reader, closeWrite func() error) {
		io.Copy(io.MultiWriter(dst, idle), from)
		closeWrite() // 只關閉單向，讓另一方向的剩餘資料送完
		if ended.Add(1) == 2 {
			close(finished)
		}
	}
	go pump(remote, ch, remote.(*net.TCPConn).CloseWrite)
	go pump(ch, remote, ch.CloseWrite)
	select {
	case <-finished:
	case <-ctx.Done():
	}
}

// forwardTarget 找出符合要求、使用者有權使用、且允許轉送的目標。
// 目的地可以寫目標名稱或位址，但連接埠必須與設定一致。
func (s *Server) forwardTarget(u *user, host string, port uint32) *target {
	for _, name := range s.permitted(u) {
		t := s.dir.Load().targets[name]
		if t == nil {
			continue
		}
		h, p, err := net.SplitHostPort(t.Address)
		if err != nil || p != strconv.FormatUint(uint64(port), 10) || (host != name && host != h) {
			continue
		}
		if t.Protocol == "tcp" || t.AllowForward { // ssh 與 rdp 預設不可轉送，避免繞過錄影
			return t
		}
	}
	return nil
}
