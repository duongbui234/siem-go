package notify

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// loopback là cửa ra ngoài được phép tới máy chủ thư giả của bài.
func loopback() *egress.Client {
	return egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
}

// roots đọc CA của máy chủ giả.
func (s *mailServer) roots() *x509.CertPool {
	s.t.Helper()
	pem, err := os.ReadFile(s.pki.CAFile)
	if err != nil {
		s.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	return pool
}

// target là đích trên máy chủ giả.
func (s *mailServer) target() EmailTarget {
	return EmailTarget{Server: s.addr, User: "ban@vi-du.test", From: "ban@vi-du.test", To: "nhan@vi-du.test"}
}

// send gửi m qua máy chủ giả, hạn limit.
func (s *mailServer) send(m Message, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(s.t.Context(), limit)
	defer cancel()
	return emailer{loopback(), s.roots()}.send(ctx, s.target(), "mat-khau-thu", m)
}

// open đọc một thư như hộp thư đọc: tiêu đề đã giải mã, và thân.
func open(t *testing.T, l letter) (header mail.Header, subject, body string) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(l.text))
	if err != nil {
		t.Fatalf("thư không đọc được: %v\n%s", err, l.text)
	}
	subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil {
		t.Fatal(err)
	}
	return m.Header, subject, strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// TestEmail_Letter: thư tới nơi nguyên vẹn qua STARTTLS, chữ Việt và dòng mở đầu bằng dấu chấm không hỏng, Message-ID là mã gửi, và mật khẩu chỉ đi sau khi có TLS.
func TestEmail_Letter(t *testing.T) {
	t.Parallel()
	s := newMailServer(t)
	m := Message{ID: uuid.New(), At: time.Now(), Subject: "[siem-go] GẤP: đĩa còn 14 GB", Body: "Dòng đầu.\n.dòng mở đầu bằng dấu chấm\n" + strings.Repeat("dài ", 100)}
	if err := s.send(m, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	got := s.got()
	if len(got) != 1 || got[0].user != "ban@vi-du.test" || got[0].password != "mat-khau-thu" || got[0].from != "FROM:<ban@vi-du.test>" || got[0].to != "TO:<nhan@vi-du.test>" {
		t.Fatalf("máy chủ nhận %+v", got)
	}
	header, subject, body := open(t, got[0])
	if subject != m.Subject || strings.TrimSuffix(body, "\n") != m.Body || header.Get("Message-Id") != "<"+m.ID.String()+"@vi-du.test>" {
		t.Errorf("tiêu đề %q, thân %q, mã %q", subject, body, header.Get("Message-Id"))
	}
	if s.insecure {
		t.Error("có mật khẩu hay thư đi trước khi có TLS")
	}
}

// TestNotify_EvilStrings_T04: chuỗi do kẻ khác đặt, như tên máy hay tên người dùng trong một câu báo, không thêm được dòng tiêu đề nào, không cắt được thư, và không giấu được chữ bằng ký tự vô hình.
func TestNotify_EvilStrings_T04(t *testing.T) {
	t.Parallel()
	s := newMailServer(t)
	for _, evil := range []string{
		"x\r\nBcc: ke-xau@vi-du.test", "x\nBcc: ke-xau@vi-du.test\n\nthân giả", "x\r\n.\r\nMAIL FROM:<gia@vi-du.test>", "x\u2028Bcc: ke-xau@vi-du.test", "an\u202etoàn", "\x1b[2Jxoá màn hình",
	} {
		m := compose(uuid.New(), "issue", mustJSON(t, Issue{Key: "wal-late", Text: evil, Opened: time.Now(), Why: "open"}), time.Now(), wireClock)
		if err := s.send(m, 10*time.Second); err != nil {
			t.Fatalf("%q: %v", evil, err)
		}
		got := s.got()
		header, subject, body := open(t, got[len(got)-1])
		if len(header) != 9 || header.Get("Bcc") != "" || got[len(got)-1].from != "FROM:<ban@vi-du.test>" {
			t.Errorf("%q thêm được tiêu đề: %v", evil, header)
		}
		if strings.ContainsAny(subject, "\r\n\x1b\u202e\u2028") || strings.ContainsAny(body, "\r\x1b\u202e\u2028") || !strings.Contains(body, m.ID.String()) {
			t.Errorf("%q: tiêu đề %q, thân %q", evil, subject, body)
		}
	}
	if n := len(s.got()); n != 6 {
		t.Errorf("máy chủ nhận %d thư, muốn 6", n)
	}
}

// TestEmail_Failures: mỗi kiểu hỏng ra đúng một loại lỗi, không loại nào mang chữ của máy chủ, địa chỉ hay mật khẩu; và máy chủ không nói TLS thì mật khẩu không rời máy.
func TestEmail_Failures(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, want string
		change     func(*mailServer)
		dial       dialer
		strangerCA bool
	}{
		{name: "sai mật khẩu", want: "smtp-535", change: func(s *mailServer) { s.refuse["AUTH"] = "535 5.7.8 ban@vi-du.test: bad mat-khau-thu" }},
		{name: "từ chối người nhận", want: "smtp-550", change: func(s *mailServer) { s.refuse["RCPT"] = "550 no such user" }},
		{name: "nhận xong rồi từ chối", want: "smtp-452", change: func(s *mailServer) { s.refuse["."] = "452 mailbox full" }},
		{name: "không nói TLS", want: "no-tls", change: func(s *mailServer) { s.plain = true }},
		{name: "chứng chỉ của CA lạ", want: "bad-certificate", strangerCA: true},
		{name: "nhận kết nối rồi im", want: "timeout", change: func(s *mailServer) { s.silent = true }},
		{name: "địa chỉ nội bộ chưa được phép", want: "blocked", dial: egress.New(egress.Config{})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newMailServer(t)
			if tt.change != nil {
				s.set(tt.change)
			}
			e := emailer{loopback(), s.roots()}
			if tt.dial != nil {
				e.dial = tt.dial
			}
			if tt.strangerCA {
				e.roots = nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			err := e.send(ctx, s.target(), logging.Secret("mat-khau-thu"), Message{ID: uuid.New(), Subject: "x", Body: "y"})
			if err == nil {
				t.Fatal("gửi được, muốn hỏng")
			}
			if got := errorKind(err); got != tt.want {
				t.Errorf("loại lỗi %q, muốn %q (%v)", got, tt.want, err)
			}
			if s.insecure || len(s.got()) != 0 {
				t.Errorf("mật khẩu đi trần: %v, số thư: %d", s.insecure, len(s.got()))
			}
		})
	}
	if got := errorKind(errors.New("ban@vi-du.test")); got != "error" {
		t.Errorf("lỗi lạ ra %q", got)
	}
}

// TestEmail_QuitFailureIsNotAFailure: máy chủ đã nhận thư rồi đứt lúc chào tạm biệt. Coi là hỏng thì thư được gửi lại.
func TestEmail_QuitFailureIsNotAFailure(t *testing.T) {
	t.Parallel()
	s := newMailServer(t)
	s.set(func(s *mailServer) { s.refuse["QUIT"] = "421 dying" })
	if err := s.send(Message{ID: uuid.New(), Subject: "x", Body: "y"}, 5*time.Second); err != nil || len(s.got()) != 1 {
		t.Errorf("send = %v, %d thư", err, len(s.got()))
	}
}

// TestParseEmailTarget: một dòng đọc lại ra đúng thứ đã viết, và mọi thứ lạ bị từ chối trước khi có kết nối nào.
func TestParseEmailTarget(t *testing.T) {
	t.Parallel()
	for _, want := range []EmailTarget{
		{Server: "smtp.vi-du.test:587", User: "ban@vi-du.test", From: "ban@vi-du.test", To: "nhan+siem@vi-du.test"},
		{Server: "[2001:db8::1]:465", User: "tai/khoan:la", From: "siem@vi-du.test", To: "nhan@vi-du.test"},
	} {
		got, err := ParseEmailTarget(want.String())
		if err != nil || got != want {
			t.Errorf("%s → %+v, %v; muốn %+v", want, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "smtp://may:587/nhan@vi-du.test", "smtp://ban:mat-khau@may:587/nhan@vi-du.test", "smtp://ban%40vi-du.test@may/nhan@vi-du.test", "smtp://ban%40vi-du.test@may:0/nhan@vi-du.test",
		"smtp://ban%40vi-du.test@:587/nhan@vi-du.test", "smtp://ban%40vi-du.test@may:587/a@vi-du.test,b@vi-du.test", "smtp://ban%40vi-du.test@may:587/Tên%20<a@vi-du.test>",
		"smtp://ban%40vi-du.test@may:587/a@vi-du.test%0d%0aBcc:b@vi-du.test", "smtp://ban%0d%0a@may:587/a@vi-du.test?from=a@vi-du.test", "http://ban%40vi-du.test@may:587/a@vi-du.test",
	} {
		if got, err := ParseEmailTarget(bad); err == nil {
			t.Errorf("ParseEmailTarget(%q) = %+v, muốn lỗi", bad, got)
		} else if strings.Contains(err.Error(), "mat-khau") {
			t.Errorf("lỗi chép lại mật khẩu: %v", err)
		}
	}
}
