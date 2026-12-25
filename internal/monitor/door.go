package monitor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// maxReply là số byte tối đa đọc của một câu trả lời, để kết nối dùng lại được mà không ôm một thân lạ.
const maxReply = 64 << 10

// HTTPDoor gửi sự kiện thử qua POST /ingest như một nguồn thật. Đích của nó là chính cửa nhận của bản cài, do cấu hình của máy khai, nên nó không đi qua gói egress: địa chỉ đó thường là loopback.
type HTTPDoor struct {
	url    string
	token  logging.Secret
	client *http.Client
}

// NewHTTPDoor kiểm địa chỉ và đọc CA; chưa nối đi đâu. caFile rỗng là tin CA của hệ điều hành. http trần chỉ được tới loopback, vì token đi trong header.
func NewHTTPDoor(address, caFile string, token logging.Secret) (*HTTPDoor, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("probe.url: want something like https://127.0.0.1:8444/ingest, without a user or password")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("probe.url: the token would travel in the clear; use https unless the door is on this machine")
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // G304: đường dẫn từ cấu hình của máy
		if err != nil {
			return nil, fmt.Errorf("probe.ca_file: %w", err)
		}
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("probe.ca_file: no certificate in it")
		}
	}
	return &HTTPDoor{url: address, token: token, client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// Một kết nối, giữ giữa hai lần gửi: mở lại mỗi mười giây thì đo cả bắt tay TLS, và nguồn thật không làm vậy.
		Transport: &http.Transport{TLSClientConfig: conf, MaxIdleConns: 1, IdleConnTimeout: time.Minute},
	}}, nil
}

// Send cài Door. Chỉ 200 là được nhận. Lỗi không mang token; hạn là của ctx.
func (d *HTTPDoor) Send(ctx context.Context, batch, line string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, strings.NewReader(line+"\n"))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.token.Reveal())
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Idempotency-Key", batch)
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxReply))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the ingest door answered %d", resp.StatusCode)
	}
	return nil
}

// Close đóng kết nối đang giữ.
func (d *HTTPDoor) Close() { d.client.CloseIdleConnections() }
