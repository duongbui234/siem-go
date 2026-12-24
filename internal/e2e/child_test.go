//go:build integration

package e2e_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// childEnv đánh dấu tiến trình con chạy siem-go; giá trị là -target. Không đặt thì TestAppHelper bỏ
// qua.
const childEnv = "E2E_CHILD_TARGET"

// adminMarker đứng đầu dòng mà tiến trình con in ra để báo địa chỉ cổng quản trị của nó.
const adminMarker = "E2E_ADMIN "

// TestAppHelper không phải test: nó là một tiến trình siem-go riêng, cho các bài cần nhiều tiến trình
// thật hay cần đo bộ nhớ của đúng một tiến trình. Bài cha điều khiển qua stdin: "stall" làm nghẽn
// đường tới Kafka, "restore" thông lại, đóng stdin là tắt êm.
func TestAppHelper(t *testing.T) {
	target := os.Getenv(childEnv)
	if target == "" {
		t.Skip("chỉ chạy như tiến trình con")
	}
	kafka := testkit.NewDialer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute) // bài cha chết thì con không sống mãi
	defer cancel()
	go func() {
		defer cancel()
		commands := bufio.NewScanner(os.Stdin)
		for commands.Scan() {
			switch commands.Text() {
			case "stall":
				kafka.Stall()
			case "restore":
				kafka.Restore()
			}
		}
		kafka.Restore() // đang nghẽn mà tắt thì producer không xả được
	}()
	listen := func(string) (net.Listener, error) {
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err == nil {
			fmt.Println(adminMarker + l.Addr().String())
		}
		return l, err
	}
	err := app.Run(ctx, []string{"-target=" + target}, os.Environ(), os.Stdout, app.WithKafkaDial(kafka.Dial), app.WithListen(listen))
	if err != nil {
		t.Fatalf("app.Run = %v", err)
	}
}

// child là một tiến trình siem-go do bài dựng.
type child struct {
	stdin io.WriteCloser
	admin string // địa chỉ cổng quản trị
	http  string // địa chỉ cửa HTTP
}

// startChild chạy chính binary test này thành một tiến trình siem-go với -target=target, chờ nó sẵn
// sàng rồi trả địa chỉ. env ghi đè biến môi trường của bản cài (giá trị đứng sau thắng). Lúc bài
// xong thì đóng stdin và đòi tiến trình thoát mã 0.
func (in *install) startChild(t *testing.T, target string, env ...string) *child {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAppHelper$") //nolint:gosec,noctx // G204: chính binary test này; vòng đời do stdin điều khiển
	cmd.Env = append(append(append(os.Environ(), in.env...), env...), childEnv+"="+target)
	out := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		defer close(done)
		waitErr = cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		select {
		case <-done:
		case <-time.After(40 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if waitErr != nil {
			t.Errorf("tiến trình con %s: %v, muốn thoát êm", target, waitErr)
		}
		if t.Failed() {
			t.Logf("log của tiến trình con %s:\n%s", target, tail(out.String(), 100))
		}
	})

	c := &child{stdin: stdin}
	eventually(t, "tiến trình con mở cổng quản trị", 30*time.Second, func() bool {
		_, rest, found := strings.Cut(out.String(), adminMarker)
		addr, _, complete := strings.Cut(rest, "\n")
		c.admin = addr
		return found && complete
	})
	waitReady(t, "http://"+c.admin+"/readyz", done)
	if target == "all" || target == "ingest" {
		c.http = listenAddr(t, out.String(), "http ingest listening")
	}
	return c
}

// waitAccepting gửi một lô một dòng tới khi cửa HTTP trả 200. /readyz 200 chưa có nghĩa producer đã
// kiểm xong topic (readyz không đợi Kafka, LLD 03 mục 6): trước lúc đó mọi lô nhận 503 ngay, và bài
// làm nghẽn Kafka hay đếm 200 sẽ thử nhầm thứ khác.
func (c *child) waitAccepting(t *testing.T, client *http.Client, token, batch string) {
	t.Helper()
	line := fmt.Appendf(nil, "<86>1 %s web01 sshd 1 - - Failed password for root from 45.9.1.2 port 4022 ssh2\n",
		time.Now().UTC().Format(time.RFC3339Nano))
	eventually(t, "cửa HTTP ghi được vào Kafka", 30*time.Second, func() bool {
		a, err := postBatch(t.Context(), client, "https://"+c.http+"/ingest", token, batch, line)
		if err != nil {
			t.Fatalf("lô thử: %v", err)
		}
		return a.status == http.StatusOK
	})
}

// tail trả n dòng cuối của s, để log của một bài dài không chôn mất lỗi.
func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// tell gửi một lệnh cho tiến trình con.
func (c *child) tell(t *testing.T, command string) {
	t.Helper()
	if _, err := io.WriteString(c.stdin, command+"\n"); err != nil {
		t.Fatalf("gửi %q cho tiến trình con: %v", command, err)
	}
}

// metric đọc một số đo không nhãn từ /metrics của tiến trình con.
func (c *child) metric(t *testing.T, name string) float64 {
	t.Helper()
	code, body := httpGet(t, "http://"+c.admin+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics = %d", code)
	}
	for line := range strings.SplitSeq(body, "\n") {
		if value, found := strings.CutPrefix(line, name+" "); found {
			v, err := strconv.ParseFloat(value, 64)
			if err != nil {
				t.Fatalf("số đo %s = %q: %v", name, value, err)
			}
			return v
		}
	}
	t.Fatalf("/metrics không có %s", name)
	return 0
}

// httpsClient trả client tin CA của bản cài, giữ tối đa perHost kết nối rảnh.
func (in *install) httpsClient(t *testing.T, perHost int) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(in.pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("tệp CA không có chứng chỉ")
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: perHost,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}
