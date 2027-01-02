package health_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/health"
)

// readyz trả mã và thân của một lần hỏi /readyz.
func readyz(t *testing.T, c *health.Checker) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	c.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	return rec.Code, strings.TrimSuffix(rec.Body.String(), "\n")
}

// readyCase là một hàng của bảng ở LLD 02 mục 3.12: dựng trạng thái, rồi mã và thân phải trả.
type readyCase struct {
	name  string
	setup func(*health.Checker)
	code  int
	body  string
}

// run dựng một Checker kiểu lab cho từng ca và so câu trả lời của /readyz.
func run(t *testing.T, cases []readyCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := health.NewChecker(nil)
			tt.setup(c)
			if code, body := readyz(t, c); code != tt.code || body != tt.body {
				t.Errorf("/readyz = %d %s\nmuốn %d %s", code, body, tt.code, tt.body)
			}
		})
	}
}

// lab đặt kiểu cài của Checker như app đặt lúc khởi động.
func lab(c *health.Checker) { c.SetInstall("lab", "") }

// /readyz chỉ nói tiến trình có nhận việc được không. Kho hay Kafka chết vẫn là 200, chỉ đổi thân:
// hạ /readyz vì một hệ dùng chung thì bộ cân bằng tải loại mọi bản cùng lúc (ADR-0029).
func TestReadyz_StoreDown(t *testing.T) {
	t.Parallel()
	run(t, []readyCase{
		{
			name: "chạy bình thường",
			setup: func(c *health.Checker) {
				lab(c)
				p := c.Probe("ingest")
				p.SetReady(true)
				p.SetDependency("kafka", true)
			},
			code: http.StatusOK, body: `{"status":"ready","profile":"lab","dependencies":{"kafka":"up"}}`,
		},
		{
			name: "kho chết",
			setup: func(c *health.Checker) {
				lab(c)
				p := c.Probe("event-sink")
				p.SetReady(true)
				p.SetDependency("kafka", true)
				p.SetDependency("clickhouse", false)
			},
			code: http.StatusOK, body: `{"status":"ready","profile":"lab","dependencies":{"clickhouse":"down","kafka":"up"}}`,
		},
		{
			name: "hàng đợi đầy: vẫn 200, thân nói vì sao",
			setup: func(c *health.Checker) {
				lab(c)
				p, q := c.Probe("ingest"), c.Probe("normalizer")
				p.SetReady(true)
				q.SetReady(true)
				p.SetPaused("kafka queue ingest.raw is 91% full")
				q.SetPaused("kafka queue events.norm is 92% full")
				q.SetPaused("")
			},
			code: http.StatusOK, body: `{"status":"ready","profile":"lab","paused":{"ingest":"kafka queue ingest.raw is 91% full"}}`,
		},
		{
			name: "hai target chung một hệ, một bên thấy chết",
			setup: func(c *health.Checker) {
				lab(c)
				a, b := c.Probe("a"), c.Probe("b")
				a.SetReady(true)
				b.SetReady(true)
				a.SetDependency("kafka", false)
				b.SetDependency("kafka", true)
			},
			code: http.StatusOK, body: `{"status":"ready","profile":"lab","dependencies":{"kafka":"down"}}`,
		},
		{
			name: "hệ chưa dùng lần nào thì không có trong thân",
			setup: func(c *health.Checker) {
				lab(c)
				c.Probe("a").SetReady(true)
			},
			code: http.StatusOK, body: `{"status":"ready","profile":"lab"}`,
		},
		{
			name: "target chưa khởi động xong",
			setup: func(c *health.Checker) {
				lab(c)
				c.Probe("event-sink")
				c.Probe("api")
				c.Probe("normalizer").SetReady(true)
			},
			code: http.StatusServiceUnavailable, body: `{"status":"not_ready","waiting":["api","event-sink"],"profile":"lab"}`,
		},
		{
			// Khe lúc khởi động: cổng quản trị đã phục vụ mà chưa target nào chạy. Trả 200 ở đó là
			// mời bộ cân bằng tải gửi log vào một cổng chưa mở.
			name: "chưa target nào đăng ký", setup: lab,
			code: http.StatusServiceUnavailable, body: `{"status":"not_ready","profile":"lab"}`,
		},
		{
			name: "kiểu một máy",
			setup: func(c *health.Checker) {
				c.SetInstall("single", "this installation does not survive losing its machine")
				c.Probe("a").SetReady(true)
			},
			code: http.StatusOK, body: `{"status":"ready","profile":"single","note":"this installation does not survive losing its machine"}`,
		},
	})
}

// Ngoài siem-go còn hai bên đọc thân này bằng cách tìm chuỗi, không phân tích JSON: HAProxy và kịch bản kiểm của keepalived
// (LLD 15 mục 4.1). Chúng tìm đúng `"kafka":"down"`, không dấu cách, trong một câu trả lời 200. Đổi chuỗi hay mã là cả hai
// lặng lẽ thôi nhận ra máy mất Kafka.
func TestReadyz_KafkaDownBody(t *testing.T) {
	t.Parallel()
	c := health.NewChecker(nil)
	lab(c)
	p := c.Probe("ingest")
	p.SetReady(true)
	p.SetDependency(health.Kafka, false)
	p.SetDependency(health.Postgres, true)
	if code, body := readyz(t, c); code != http.StatusOK || !strings.Contains(body, `"kafka":"down"`) {
		t.Errorf("/readyz = %d %s, muốn 200 và thân chứa \"kafka\":\"down\"", code, body)
	}
}

// Đang tắt là 503 dù mọi target còn sẵn sàng và mọi hệ còn sống.
func TestReadyz_ShuttingDown503(t *testing.T) {
	t.Parallel()
	run(t, []readyCase{{
		name: "đang tắt",
		setup: func(c *health.Checker) {
			lab(c)
			p := c.Probe("a")
			p.SetReady(true)
			p.SetDependency("postgres", true)
			c.ShuttingDown()
		},
		code: http.StatusServiceUnavailable, body: `{"status":"stopping","profile":"lab","dependencies":{"postgres":"up"}}`,
	}})
}

// siem_dependency_up có một chuỗi số cho mỗi (target, hệ) đã dùng, để báo động biết ai thấy hệ nào
// chết; thân /readyz chỉ gộp theo hệ.
func TestChecker_DependencyMetric(t *testing.T) {
	t.Parallel()
	c := health.NewChecker(nil)
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	sink, normalizer := c.Probe("event-sink"), c.Probe("normalizer")
	if got := series(t, reg); got != "" {
		t.Errorf("trước lần dùng đầu đã có số đo:\n%s", got)
	}
	sink.SetDependency("clickhouse", true)
	sink.SetDependency("clickhouse", false)
	normalizer.SetDependency("kafka", true)
	want := "siem_dependency_up clickhouse event-sink 0\nsiem_dependency_up kafka normalizer 1\n"
	if got := series(t, reg); got != want {
		t.Errorf("số đo:\n%s\nmuốn:\n%s", got, want)
	}
}

// series trả mỗi chuỗi số của reg một dòng "tên giá-trị-nhãn… giá-trị"; nhãn theo thứ tự tên.
func series(t *testing.T, reg *prometheus.Registry) string {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var out strings.Builder
	for _, f := range families {
		for _, m := range f.GetMetric() {
			out.WriteString(f.GetName())
			for _, l := range m.GetLabel() {
				out.WriteString(" " + l.GetValue())
			}
			out.WriteString(" " + strconv.FormatFloat(m.GetGauge().GetValue(), 'g', -1, 64) + "\n")
		}
	}
	return out.String()
}

// TestCloseWhenDraining: trước lúc tắt câu trả lời không bị đụng tới; từ lúc ShuttingDown thì mọi yêu cầu mới vẫn được phục vụ
// như thường nhưng câu trả lời bảo đóng kết nối (LLD 15c mục 3.5). Mọi Probe thấy cùng một kênh, và gọi ShuttingDown hai lần
// không panic (đóng kênh hai lần là panic).
func TestCloseWhenDraining(t *testing.T) {
	t.Parallel()
	c := health.NewChecker(nil)
	h := health.CloseWhenDraining(c.Probe("ingest").Draining(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	// ask gửi một yêu cầu, đòi handler bên trong vẫn chạy, và trả header Connection của câu trả lời.
	ask := func() string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/ingest", nil))
		if rec.Code != http.StatusAccepted {
			t.Errorf("mã %d, muốn mã của handler bên trong", rec.Code)
		}
		return rec.Header().Get("Connection")
	}
	if got := ask(); got != "" {
		t.Errorf("chưa tắt mà Connection = %q", got)
	}
	select {
	case <-c.Probe("api").Draining():
		t.Error("Draining đóng khi chưa tắt")
	default:
	}
	c.ShuttingDown()
	c.ShuttingDown()
	if got := ask(); got != "close" {
		t.Errorf("đang tắt mà Connection = %q, muốn close", got)
	}
	select {
	case <-c.Probe("api").Draining():
	default:
		t.Error("Draining của target khác chưa đóng")
	}
}
