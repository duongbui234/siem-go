package notify

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// mailServer là một máy chủ thư tối thiểu trên loopback, nói TLS bằng chứng chỉ của một CA riêng. Nó chỉ biết những lệnh mà emailer dùng, và giữ mọi thư đã nhận.
type mailServer struct {
	t    *testing.T
	pki  *testkit.PKI
	conf *tls.Config
	addr string
	// implicit là TLS ngay từ byte đầu, như cổng 465.
	implicit bool

	mu       sync.Mutex
	plain    bool              // không nói TLS
	refuse   map[string]string // lệnh → câu trả lời thay cho 250
	silent   bool              // nhận kết nối rồi im
	letters  []letter
	logins   int
	insecure bool // có lệnh AUTH hay DATA tới khi chưa có TLS
}

// letter là một thư đã nhận trọn.
type letter struct{ user, password, from, to, text string }

// newMailServer bật máy chủ; nó tắt khi bài xong.
func newMailServer(t *testing.T) *mailServer {
	t.Helper()
	s := &mailServer{t: t, pki: testkit.NewPKI(t), refuse: map[string]string{}}
	pair := s.pki.Server(t)
	cert, err := tls.LoadX509KeyPair(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	s.conf = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // máy chủ sống bằng bài
	if err != nil {
		t.Fatal(err)
	}
	s.addr = l.Addr().String()
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
			wg.Go(func() { s.talk(conn) })
		}
	})
	return s
}

// set đổi cách cư xử của máy chủ giữa bài.
func (s *mailServer) set(change func(*mailServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

// got trả các thư đã nhận.
func (s *mailServer) got() []letter {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]letter(nil), s.letters...)
}

// talk nói chuyện với một kết nối tới khi nó đóng.
func (s *mailServer) talk(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	s.mu.Lock()
	silent, plain, refuse := s.silent, s.plain, s.refuse
	s.mu.Unlock()
	secure := s.implicit
	if secure {
		conn = tls.Server(conn, s.conf)
	}
	r := bufio.NewReader(conn)
	say := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	if silent {
		_, _ = r.ReadString('\n')
		return
	}
	say("220 thu.test ESMTP")
	var l letter
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		if verb == "AUTH" || verb == "DATA" {
			s.set(func(s *mailServer) { s.insecure = s.insecure || !secure })
		}
		if answer, ok := refuse[verb]; ok {
			say(answer)
			continue
		}
		switch verb {
		case "EHLO":
			if plain || secure {
				say("250-thu.test")
				say("250 AUTH PLAIN")
			} else {
				say("250-thu.test")
				say("250 STARTTLS")
			}
		case "STARTTLS":
			say("220 go")
			conn, secure = tls.Server(conn, s.conf), true
			r = bufio.NewReader(conn)
		case "AUTH":
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(arg, "PLAIN "))
			if parts := strings.Split(string(raw), "\x00"); len(parts) == 3 {
				l.user, l.password = parts[1], parts[2]
			}
			s.set(func(s *mailServer) { s.logins++ })
			say("235 ok")
		case "MAIL":
			l.from = arg
			say("250 ok")
		case "RCPT":
			l.to = arg
			say("250 ok")
		case "DATA":
			say("354 go")
			var text strings.Builder
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				text.WriteString(strings.TrimPrefix(line, "."))
			}
			l.text = text.String()
			if answer, ok := refuse["."]; ok {
				say(answer)
				continue
			}
			s.set(func(s *mailServer) { s.letters = append(s.letters, l) })
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("500 what")
		}
	}
}
