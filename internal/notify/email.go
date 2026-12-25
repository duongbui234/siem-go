package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// implicitTLS là cổng mà TLS bắt đầu ngay từ byte đầu tiên. Mọi cổng khác nói STARTTLS.
const implicitTLS = "465"

// errNoTLS là lỗi khi máy chủ thư không chịu nói TLS. Không bao giờ gửi mật khẩu trần, kể cả khi người vận hành muốn.
var errNoTLS = errors.New("the mail server does not offer TLS")

// EmailTarget là đích của một kênh email: gửi tới ai, qua máy chủ nào, đăng nhập bằng tên gì. Mật khẩu không nằm ở đây.
type EmailTarget struct {
	Server string // máy:cổng
	User   string // tên đăng nhập, thường là địa chỉ thư
	From   string // địa chỉ người gửi; rỗng khi khai thì là User
	To     string // đúng một địa chỉ
}

// String viết đích thành một dòng để lưu: smtp://người-dùng@máy:cổng/người-nhận, thêm ?from= khi người gửi khác tên đăng nhập. Bí mật của kênh bị buộc vào chính dòng này.
func (t EmailTarget) String() string {
	u := url.URL{Scheme: "smtp", User: url.User(t.User), Host: t.Server, Path: "/" + t.To}
	if t.From != "" && t.From != t.User {
		u.RawQuery = url.Values{"from": {t.From}}.Encode()
	}
	return u.String()
}

// ParseEmailTarget đọc dòng do String viết, và kiểm từng phần. Địa chỉ phải là một địa chỉ trần: có tên hiển thị, có hai người nhận, hay có xuống dòng thì từ chối.
func ParseEmailTarget(s string) (EmailTarget, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "smtp" || u.User == nil {
		return EmailTarget{}, errors.New("email target: want smtp://user@server:port/recipient")
	}
	if _, has := u.User.Password(); has {
		return EmailTarget{}, errors.New("email target: the password must not be part of it")
	}
	t := EmailTarget{Server: u.Host, User: u.User.Username(), From: u.Query().Get("from"), To: strings.TrimPrefix(u.Path, "/")}
	if t.From == "" {
		t.From = t.User
	}
	host, port, err := net.SplitHostPort(t.Server)
	if err != nil || host == "" {
		return EmailTarget{}, fmt.Errorf("email target: want the server as host:port, got %q", t.Server)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return EmailTarget{}, fmt.Errorf("email target: bad port %q", port)
	}
	if t.User == "" || strings.ContainsFunc(t.User, unsafe) {
		return EmailTarget{}, errors.New("email target: bad user name")
	}
	for _, a := range []string{t.From, t.To} {
		if parsed, err := mail.ParseAddress(a); err != nil || parsed.Address != a {
			return EmailTarget{}, fmt.Errorf("email target: %q is not a plain mail address", a)
		}
	}
	return t, nil
}

// dialer mở kết nối ra ngoài; egress.Client cài nó.
type dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// emailer gửi thư qua SMTP. net/smtp có sẵn SendMail, nhưng nó không có hạn thời gian nào: một máy chủ nhận kết nối rồi im là goroutine của kênh kẹt mãi. Nên ở đây tự nối, và đặt hạn lên chính kết nối.
type emailer struct {
	dial  dialer
	roots *x509.CertPool // nil là CA của hệ điều hành; chỉ test đặt
}

// send gửi m tới target. Trả nil khi và chỉ khi máy chủ đã nhận trọn thư. Hạn là của ctx, nên ctx phải có hạn.
func (e emailer) send(ctx context.Context, target EmailTarget, password logging.Secret, m Message) (err error) {
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err) // kết nối bị đóng vì hết hạn thì lỗi của nó chỉ nói "đã đóng"
		}
	}()
	host, port, err := net.SplitHostPort(target.Server)
	if err != nil {
		return err
	}
	conn, err := e.dial.DialContext(ctx, "tcp", target.Server)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	// Hạn của ctx đã nằm trên kết nối; còn huỷ thì không, nên phải tự đóng để Read đang chờ trả về.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: e.roots}
	if port == implicitTLS {
		conn = tls.Client(conn, conf)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if port != implicitTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errNoTLS
		}
		if err := c.StartTLS(conf); err != nil {
			return err
		}
	}
	if err := c.Auth(smtp.PlainAuth("", target.User, password.Reveal(), host)); err != nil {
		return err
	}
	if err := c.Mail(target.From); err != nil {
		return err
	}
	if err := c.Rcpt(target.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(mailText(target, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil { // câu trả lời 250 cho cả thư nằm ở đây
		return err
	}
	_ = c.Quit() // thư đã được nhận; chào tạm biệt hỏng thì không phải gửi lại
	return nil
}

// mailText dựng cả thư: phần đầu rồi thân. Mọi chữ trong tiêu đề đi qua oneLine, nên không chuỗi nào thêm được một dòng tiêu đề (T-04). Message-ID là mã gửi: gửi lại thì hộp thư thấy cùng một mã.
func mailText(t EmailTarget, m Message) []byte {
	domain := t.From[strings.LastIndexByte(t.From, '@')+1:]
	var b bytes.Buffer
	for _, h := range [][2]string{
		{"From", (&mail.Address{Name: "siem-go", Address: t.From}).String()},
		{"To", t.To},
		{"Subject", mime.QEncoding.Encode("utf-8", oneLine(m.Subject))},
		{"Date", m.At.Format(time.RFC1123Z)},
		{"Message-ID", "<" + m.ID.String() + "@" + domain + ">"},
		{"Auto-Submitted", "auto-generated"}, // để trình trả lời tự động không trả lời
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = io.WriteString(w, strings.ReplaceAll(m.Body, "\n", "\r\n")) // ghi vào bộ nhớ không lỗi
	_ = w.Close()
	return b.Bytes()
}

// errorKind đổi một lỗi gửi thành loại lỗi để lưu và log: đủ để biết sửa ở đâu, và không bao giờ có chữ của bên nhận, vốn hay chép lại địa chỉ hay một phần thư (T-17).
func errorKind(err error) string {
	var (
		status *statusError
		reply  *textproto.Error
		cert   *tls.CertificateVerificationError
		dns    *net.DNSError
		op     net.Error
	)
	switch {
	case errors.Is(err, errNoTLS):
		return "no-tls"
	case errors.Is(err, errSealed):
		return "secret-unreadable"
	case errors.Is(err, errBadURL):
		return "bad-address"
	case errors.As(err, &status):
		return "http-" + strconv.Itoa(status.code)
	case errors.As(err, &reply):
		return "smtp-" + strconv.Itoa(reply.Code)
	case errors.As(err, &cert):
		return "bad-certificate"
	case errors.Is(err, egress.ErrBlocked):
		return "blocked"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &op) && op.Timeout():
		return "timeout"
	case errors.As(err, &dns):
		return "dns"
	case op != nil, errors.Is(err, io.EOF), errors.Is(err, net.ErrClosed):
		return "network"
	}
	return "error"
}
