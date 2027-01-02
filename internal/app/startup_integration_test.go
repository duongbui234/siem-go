//go:build integration

package app_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// createTopics tạo trên Kafka của lab các topic có tên trong keep, đúng như `siemctl migrate up`
// tạo cho bản cài kiểu p ở 5 EPS, rồi xoá khi test xong. adjust (nil: giữ nguyên) sửa spec trước
// khi tạo, để dựng một topic yếu. Chỉ trả về khi từng broker đã thấy topic.
func createTopics(t *testing.T, p install.Profile, names kafkax.Names, adjust func(*kafkax.TopicSpec), keep ...string) {
	t.Helper()
	var specs []kafkax.TopicSpec
	for _, s := range kafkax.Topics(names, p, kafkax.Load{EPS: 5, LogBytes: 310}) {
		if !slices.Contains(keep, s.Name) {
			continue
		}
		if adjust != nil {
			adjust(&s)
		}
		specs = append(specs, s)
	}
	admin, err := kafkax.NewTopicAdmin(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	t.Cleanup(func() { // chạy trước admin.Close: Cleanup gọi ngược thứ tự đăng ký
		if _, err := testkit.Admin(t).DeleteTopics(context.Background(), keep...); err != nil {
			t.Logf("xoá topic: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	changes, err := admin.Plan(ctx, specs)
	if err != nil {
		t.Fatalf("lập kế hoạch tạo topic: %v", err)
	}
	if err := admin.Apply(ctx, changes); err != nil {
		t.Fatalf("tạo topic: %v", err)
	}
	for _, s := range specs {
		testkit.WaitTopic(t, s.Name, s.Partitions, int(s.Replicas))
	}
}

// logValue trả giá trị chuỗi của khoá key trong dòng log đầu tiên có msg; rỗng khi chưa có.
func logValue(logs *logBuffer, msg, key string) string {
	for _, line := range logs.lines() {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["msg"] == msg {
			v, _ := rec[key].(string)
			return v
		}
	}
	return ""
}

// endOffsets trả tổng offset cuối của topic, tức số bản ghi đã từng ghi vào nó.
func endOffsets(t *testing.T, topic string) int64 {
	t.Helper()
	ends, err := testkit.Admin(t).ListEndOffsets(t.Context(), topic)
	if err == nil {
		err = ends.Error()
	}
	if err != nil {
		t.Fatalf("đọc offset cuối của %s: %v", topic, err)
	}
	var n int64
	for _, o := range ends[topic] {
		n += o.Offset
	}
	return n
}

// wantClosed đòi cửa nhận đóng kết nối trong 10 giây.
func wantClosed(t *testing.T, conn *tls.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err := conn.Read(make([]byte, 1))
	if ne, ok := errors.AsType[net.Error](err); err == nil || ok && ne.Timeout() {
		t.Fatalf("cửa nhận không đóng kết nối: %v", err)
	}
}

// sendLine gửi dòng syslog thứ i qua kết nối.
func sendLine(t *testing.T, conn *tls.Conn, i int) {
	t.Helper()
	line := "<86>1 2026-12-24T10:00:00Z web-01 sshd 100 - - Failed password for root from 10.0.0." + strconv.Itoa(i) + " port 22 ssh2\n"
	if _, err := io.WriteString(conn, line); err != nil {
		t.Fatalf("gửi log: %v", err)
	}
}

// dialSyslog mở kết nối TLS tới cửa nhận bằng chứng chỉ client, đóng khi test xong.
func dialSyslog(t *testing.T, addr string, pki *testkit.PKI, client testkit.Pair) *tls.Conn {
	t.Helper()
	caPEM, err := os.ReadFile(pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	pair, err := tls.LoadX509KeyPair(client.CertFile, client.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	d := tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("nối tới cửa nhận: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*tls.Conn)
}

// Kafka chết lúc khởi động: tiến trình chờ chứ không thoát, /readyz 503 vì chưa đo được hàng đợi nên chưa lô
// nào được nhận, và cửa syslog bắt tay xong nhưng chưa đọc dòng log nào. Kafka sống lại thì topic mới được kiểm: đạt thì log đang chờ
// được đọc và ghi; còn một bản sao thì tiến trình thoát và không bản ghi nào được ghi (LLD 02 mục
// 3.5, F-14). Kafka "chết" ở đây là đường quay số bị cắt, vì lab dùng chung cho mọi bài.
func TestApp_KafkaDownAtStart_F14(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		adjust  func(*kafkax.TopicSpec)
		wantErr []string // đoạn phải có trong lỗi của Run; rỗng: tiến trình chạy tiếp
	}{
		{name: "sống lại với topic đạt"},
		{
			name:    "sống lại với topic một bản sao",
			adjust:  func(s *kafkax.TopicSpec) { s.Replicas, s.MinInSync = 1, 1 },
			wantErr: []string{"ingest.raw: replication factor is 1, need at least 3", "(install.profile=lab)"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			prefix := testkit.Name(t, "start") + "-"
			names := kafkax.NewNames(prefix)
			createTopics(t, install.Lab, names, tt.adjust, names.IngestRaw)

			pki := testkit.NewPKI(t)
			server := pki.Server(t)
			web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
			// Cửa nhận cần bản chụp nguồn để biết chứng chỉ của ai, nên PostgreSQL phải sống.
			db := testkit.MigratedPostgres(t)
			identity := testkit.InstallPostgres(t, db)
			seedSource(t, db, web01)
			seedCert(t, db, "web-01", web)
			env := []string{
				"SIEM_INSTALL_ID=" + identity.ID.String(),
				// lab đòi topic y như cluster; cluster thì bị từ chối ngay vì cầm mật khẩu công khai của lab.
				"SIEM_INSTALL_PROFILE=lab",
				// Bản cài của bài không có máy cân bằng tải: không chờ 8 giây của kiểu lab mỗi lần tắt (LLD 15c mục 3.5).
				"SIEM_SHUTDOWN_DRAIN_DELAY=0s",
				"SIEM_INSTALL_DESIGN_EPS=5",
				"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
				"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
				"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
				"SIEM_INGEST_SYSLOG_TLS_ADDR=127.0.0.1:0",
				"SIEM_INGEST_HTTP_ADDR=127.0.0.1:0",
				"SIEM_INGEST_TLS_CERT=" + server.CertFile,
				"SIEM_INGEST_TLS_KEY=" + server.KeyFile,
				"SIEM_INGEST_CLIENT_CA=" + pki.CAFile,
				"SIEM_STATE_DIR=" + t.TempDir(),
				"SIEM_POSTGRES_DSN=" + testkit.PostgresDSNAs(t, db, "siem_app", testkit.PostgresServicePassword).Reveal(),
			}
			kafka := testkit.NewDialer(t)
			kafka.Cut()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			logs := &logBuffer{}
			l := newPipeListener()
			done := make(chan struct{})
			var runErr error
			go func() {
				defer close(done)
				runErr = app.Run(ctx, []string{"-target=ingest"}, env, logs,
					app.WithListen(func(string) (net.Listener, error) { return l, nil }),
					app.WithKafkaDial(kafka.Dial))
				_ = l.Close()
			}()
			defer func() { cancel(); <-done }()
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("log của tiến trình:\n%s", strings.Join(logs.lines(), "\n"))
				}
			})

			a := newAdmin(t, l)
			// Bảng nguồn đã nạp thì cửa mới biết chứng chỉ của ai; thứ duy nhất còn chờ là lần đo hàng đợi.
			waitUntil(t, "chỉ còn ingest phải chờ khi Kafka chết", func() bool {
				_, body := a.get("/readyz")
				return strings.Contains(body, `"waiting":["ingest"]`) && logValue(logs, "syslog tls listening", "addr") != ""
			})
			// Hai kết nối cùng chờ một cổng: mở cổng phải đánh thức cả hai, không chỉ một.
			addr := logValue(logs, "syslog tls listening", "addr")
			for c := range 2 {
				conn := dialSyslog(t, addr, pki, web)
				for i := range 3 {
					line := "<86>1 2026-12-24T10:00:00Z web-01 sshd 100 - - Failed password for root from 10.0." +
						strconv.Itoa(c) + "." + strconv.Itoa(i) + " port 22 ssh2\n"
					if _, err := io.WriteString(conn, line); err != nil {
						t.Fatalf("gửi log: %v", err)
					}
				}
			}
			// Đủ lâu cho Guard hỏi hỏng ít nhất một lần (hạn 5 s một lần hỏi).
			waitUntil(t, "Guard báo đang chờ Kafka", func() bool {
				return logValue(logs, "cannot check kafka topics yet, not reading or writing", "dependency") == "kafka"
			})
			select {
			case <-done:
				t.Fatalf("Run = %v khi Kafka chết lúc khởi động, muốn chờ", runErr)
			default:
			}
			code, body := a.get("/readyz")
			if code != http.StatusServiceUnavailable || !strings.Contains(body, `"waiting":["ingest"]`) ||
				!strings.Contains(body, `"kafka":"down"`) || !strings.Contains(body, "has not been measured yet") {
				t.Errorf("/readyz = %d %s khi Kafka chết lúc khởi động, muốn 503, kafka \"down\" và lý do chưa nhận", code, body)
			}
			// Chuỗi số đo theo nguồn chỉ có khi một bản ghi của nguồn đã vào hàng đợi, tức đã được đọc.
			if _, body := a.get("/metrics"); strings.Contains(body, "siem_ingest_queue_bytes{source=") {
				t.Errorf("cửa nhận đã đọc log trước khi topic được kiểm:\n%s", grep(body, "siem_ingest_queue"))
			}

			kafka.Restore()
			if len(tt.wantErr) == 0 {
				waitUntil(t, "6 bản ghi vào ingest.raw", func() bool { return endOffsets(t, names.IngestRaw) == 6 })
				waitUntil(t, "/readyz 200 khi Kafka sống lại", func() bool {
					code, _ := a.get("/readyz")
					return code == http.StatusOK
				})
				cancel()
				<-done
				if runErr != nil {
					t.Errorf("Run khi tắt = %v, muốn nil", runErr)
				}
				return
			}
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("tiến trình vẫn chạy 30 s sau khi Kafka sống lại với topic yếu")
			}
			for _, want := range tt.wantErr {
				if runErr == nil || !strings.Contains(runErr.Error(), want) {
					t.Errorf("Run = %v, muốn lỗi chứa %q", runErr, want)
				}
			}
			if code := app.ExitCode(runErr); code != 1 {
				t.Errorf("mã thoát %d, muốn 1", code)
			}
			if n := endOffsets(t, names.IngestRaw); n != 0 {
				t.Errorf("%d bản ghi đã vào topic yếu, muốn 0", n)
			}
		})
	}
}

// waitUntil thăm ok mỗi 50 ms tới khi trả true, tối đa 30 s. what nói đang chờ gì, cho lỗi.
func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	waitUntilFor(t, what, 30*time.Second, ok)
}

// waitUntilFor như waitUntil với hạn limit, cho việc phải đi qua nhiều dữ liệu.
func waitUntilFor(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("chờ quá %s: %s", limit, what)
		}
	}
}

// grep trả các dòng của body có chứa sub, cho thông báo lỗi ngắn.
func grep(body, sub string) string {
	var out strings.Builder
	for line := range strings.Lines(body) {
		if strings.Contains(line, sub) {
			out.WriteString(line)
		}
	}
	return out.String()
}
