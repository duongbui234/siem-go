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
	"os/signal"
	"strconv"
	"strings"
	"syscall"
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

// cutEnv liệt kê, cách nhau dấu phẩy, những hệ mà tiến trình con thấy đã chết ngay từ lúc khởi động
// (kafka, clickhouse, postgres): bài cần khởi động một tiến trình trong lúc hệ đó đang chết.
const cutEnv = "E2E_CUT"

// ackMarker đứng đầu dòng tiến trình con in ra sau khi làm xong một lệnh, kèm nguyên lệnh. Bài cha
// chờ dòng này rồi mới làm tiếp: không chờ thì log gửi ngay sau lệnh cắt có thể vẫn đi lọt.
const ackMarker = "E2E_DONE "

// TestAppHelper không phải test: nó là một tiến trình siem-go riêng, cho các bài cần nhiều tiến trình
// thật hay cần đo bộ nhớ của đúng một tiến trình. Ba hệ ngoài được nối qua ba công tắc riêng; bài cha
// điều khiển qua stdin, mỗi dòng "<cut|stall|restore> <kafka|clickhouse|postgres>", "kill <điểm>"
// (killer_test.go, chỉ khi đặt E2E_KILLABLE) hay "leak" (faults_test.go). Lỗi cài sẵn đọc từ
// E2E_FAULT. Đóng stdin hay gửi SIGTERM là tắt êm. Công tắc nằm trong tiến trình con nên
// làm hỏng đường của riêng nó, không đụng lab dùng chung.
func TestAppHelper(t *testing.T) {
	target := os.Getenv(childEnv)
	if target == "" {
		t.Skip("chỉ chạy như tiến trình con")
	}
	deps := map[string]*testkit.Dialer{
		"kafka": testkit.NewDialer(t), "clickhouse": testkit.NewDialer(t), "postgres": testkit.NewDialer(t),
	}
	for name := range strings.SplitSeq(os.Getenv(cutEnv), ",") {
		if d, known := deps[name]; known {
			d.Cut()
		} else if name != "" {
			t.Fatalf("%s: không có hệ %q", cutEnv, name)
		}
	}
	kafka, clickhouse, postgres := deps["kafka"].Dial, deps["clickhouse"].Dial, deps["postgres"].Dial
	var kill *killer
	if name, value, _ := strings.Cut(killableEnv, "="); os.Getenv(name) == value {
		kill = &killer{}
		kafka, clickhouse, postgres = kill.kafka(kafka), kill.clickhouse(clickhouse), kill.postgres(postgres)
	}
	// Hạn chỉ là chốt an toàn: bài cha chết thì stdin đóng và tiến trình con tắt theo. Phải dài hơn một
	// phần của lượt giết ngẫu nhiên, nơi có tiến trình không bị giết lần nào suốt cả lượt.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Hour)
	defer cancel()
	// SIGTERM đi đúng đường của cmd/siem-go: huỷ ctx của app.Run, không thì tín hiệu giết thẳng tiến trình.
	ctx, stopSignals := signal.NotifyContext(ctx, syscall.SIGTERM)
	defer stopSignals()
	go func() {
		defer cancel()
		commands := bufio.NewScanner(os.Stdin)
		for commands.Scan() {
			line := commands.Text()
			ack := func() { fmt.Println(ackMarker + line) }
			if line == "leak" {
				leak(ctx)
				ack()
				continue
			}
			verb, name, _ := strings.Cut(line, " ")
			d, known := deps[name]
			switch {
			case verb == "kill" && kill != nil:
				if err := kill.arm(name, ack); err != nil {
					t.Error(err)
				}
				continue
			case known && verb == "cut":
				d.Cut()
			case known && verb == "stall":
				d.Stall()
			case known && verb == "restore":
				d.Restore()
			default:
				// Lệnh gõ sai mà bỏ qua thì bài "dừng kho" xanh trong khi không kho nào bị dừng.
				t.Errorf("lệnh lạ %q", line)
				continue
			}
			ack()
		}
		for _, d := range deps {
			d.Restore() // đang nghẽn mà tắt thì producer không xả được
		}
	}()
	listen := func(string) (net.Listener, error) {
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err == nil {
			fmt.Println(adminMarker + l.Addr().String())
		}
		return l, err
	}
	opts := append(faultOptions(), app.WithListen(listen),
		app.WithKafkaDial(kafka),
		app.WithClickHouseDial(clickhouse),
		app.WithPostgresDial(postgres))
	err := app.Run(ctx, []string{"-target=" + target}, os.Environ(), os.Stdout, opts...)
	if err != nil {
		t.Fatalf("app.Run = %v", err)
	}
}

// child là một tiến trình siem-go do bài dựng.
type child struct {
	proc  *os.Process
	out   *syncBuffer   // ra chuẩn và ra lỗi
	done  chan struct{} // đóng khi tiến trình đã chết
	err   error         // kết quả Wait; đọc sau khi done đóng
	gone  bool          // bài đã giết hay chờ nó tự thoát: lúc dọn đừng đòi thoát êm
	stdin io.WriteCloser
	admin string // địa chỉ cổng quản trị
	http  string // địa chỉ cửa HTTP nhận log; rỗng khi target không có ingest
	api   string // địa chỉ REST của cảnh báo; rỗng khi target không có api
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
	c := &child{stdin: stdin, proc: cmd.Process, out: out, done: make(chan struct{})}
	done := c.done
	go func() {
		defer close(done)
		c.err = cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		select {
		case <-done:
		case <-time.After(40 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if c.err != nil && !c.gone {
			t.Errorf("tiến trình con %s: %v, muốn thoát êm", target, c.err)
		}
		if t.Failed() && !in.quiet {
			t.Logf("log của tiến trình con %s:\n%s", target, tail(out.String(), 100))
		}
	})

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
	if target == "all" || target == "api" {
		c.api = listenAddr(t, out.String(), "api listening")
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

// kill giết tiến trình con bằng SIGKILL, như mất điện, và chờ nó chết hẳn: không defer nào chạy,
// không rời nhóm Kafka, không trả quyền.
func (c *child) kill(t *testing.T) {
	t.Helper()
	c.gone = true
	if err := c.proc.Kill(); err != nil {
		t.Fatalf("SIGKILL tiến trình con: %v", err)
	}
	<-c.done
}

// terminate gửi SIGTERM cho tiến trình con, như docker stop, và trả lúc gửi. Không chờ nó thoát.
func (c *child) terminate(t *testing.T) time.Time {
	t.Helper()
	at := time.Now()
	if err := c.proc.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM tiến trình con: %v", err)
	}
	return at
}

// exited chờ tiến trình con tự thoát và trả mọi thứ nó đã in; quá limit thì bài hỏng.
func (c *child) exited(t *testing.T, limit time.Duration) string {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(limit):
		t.Fatalf("tiến trình con không tự thoát sau %s; log:\n%s", limit, tail(c.out.String(), 50))
	}
	c.gone = true
	if c.err == nil {
		t.Errorf("tiến trình con thoát mã 0, muốn lỗi")
	}
	return c.out.String()
}

// tail trả n dòng cuối của s, để log của một bài dài không chôn mất lỗi.
func tail(s string, n int) string {
	lines := strings.Split(s, "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// tell gửi một lệnh cho tiến trình con và chờ nó báo đã làm xong. Chỉ gọi từ goroutine của bài.
func (c *child) tell(t *testing.T, command string) {
	t.Helper()
	done := ackMarker + command + "\n"
	before := strings.Count(c.out.String(), done)
	if _, err := io.WriteString(c.stdin, command+"\n"); err != nil {
		t.Fatalf("gửi %q cho tiến trình con: %v", command, err)
	}
	eventually(t, "tiến trình con làm lệnh "+command, 10*time.Second, func() bool {
		return strings.Count(c.out.String(), done) > before
	})
}

// gauge đọc một chuỗi số, ghi đúng như ở /metrics (kể cả nhãn, nhãn xếp theo tên), từ cổng quản trị
// của tiến trình con; ok false khi chuỗi chưa có.
func (c *child) gauge(t *testing.T, series string) (value float64, ok bool) {
	t.Helper()
	code, body := httpGet(t, "http://"+c.admin+"/metrics")
	if code != http.StatusOK {
		t.Fatalf("/metrics = %d", code)
	}
	for line := range strings.SplitSeq(body, "\n") {
		if rest, found := strings.CutPrefix(line, series+" "); found {
			v, err := strconv.ParseFloat(rest, 64)
			if err != nil {
				t.Fatalf("số đo %s = %q: %v", series, rest, err)
			}
			return v, true
		}
	}
	return 0, false
}

// metric đọc một chuỗi số mà bài đòi phải có.
func (c *child) metric(t *testing.T, series string) float64 {
	t.Helper()
	v, ok := c.gauge(t, series)
	if !ok {
		t.Fatalf("/metrics không có %s", series)
	}
	return v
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
