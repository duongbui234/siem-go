package collectors_test

// Bài này đọc bốn tệp mẫu mà không chạy collector nào, nên nằm trong `make check`. Nó giữ những điều LLD 10 mục 3.12
// đòi ở mẫu: đệm trên đĩa, gửi lại không giới hạn, lô nằm trong trần của cửa nhận, token không nằm trong mẫu. Hành vi
// thật của từng collector do TestE2E_Collectors_INV01 kiểm (cần Docker và lab).

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/deploy/collectors"
)

const (
	// maxBody và maxRecords là trần của cửa nhận (maxBodyBytes, maxRecordsPerBatch ở internal/ingest/http.go). Lô
	// quá một trong hai bị 413, và Vector, Fluent Bit, OTel bỏ cả lô.
	maxBody    = 4 << 20
	maxRecords = 10_000
	// wantRecords là số bản ghi nhiều nhất một lô mà mẫu nào cũng được đặt (LLD 10 mục 3.12).
	wantRecords = 1000
)

// sample trả mẫu của tệp file, hỏng bài nếu không có.
func sample(t *testing.T, file string) collectors.Sample {
	t.Helper()
	for _, s := range collectors.Samples() {
		if s.File == file {
			return s
		}
	}
	t.Fatalf("không có mẫu %s", file)
	return collectors.Sample{}
}

// code trả nội dung của mẫu đã bỏ dòng chú thích, để một lời nhắc trong chú thích không được tính là đã cấu hình.
func code(content string) string {
	var out []string
	for line := range strings.SplitSeq(content, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// parseYAML giải mẫu YAML vào into. Tệp sai cú pháp thì hỏng bài ở đây, không đợi tới lúc người dùng chép.
func parseYAML(t *testing.T, file string, into any) {
	t.Helper()
	if err := yaml.Unmarshal([]byte(sample(t, file).Content), into); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}

// TestSamples: mẫu nào cũng ghi image đã thử có digest, nói tên tệp bí mật nó đọc, có đúng một chỗ tên máy và một chỗ
// cổng cho người dùng đổi, và không chứa token.
func TestSamples(t *testing.T) {
	t.Parallel()
	all := collectors.Samples()
	if len(all) != 4 {
		t.Fatalf("%d mẫu, muốn bốn: rsyslog, Vector, Fluent Bit, OpenTelemetry Collector", len(all))
	}
	image := regexp.MustCompile(`^\S+:[\w.-]+@sha256:[0-9a-f]{64}$`)
	token := regexp.MustCompile(`sgo_[0-9A-Za-z_-]{8,}`)
	for _, s := range all {
		t.Run(s.File, func(t *testing.T) {
			t.Parallel()
			if !image.MatchString(s.Image) {
				t.Errorf("image đã thử = %q, muốn tên:tag@sha256:…", s.Image)
			}
			if path.Dir(s.Secret) != "/etc/siem-go" || !strings.Contains(s.Content, s.Secret) {
				t.Errorf("tệp bí mật %q phải nằm ở /etc/siem-go và được mẫu nhắc tên", s.Secret)
			}
			if !strings.Contains(s.Content, "0600") {
				t.Error("mẫu không nói quyền 0600 của tệp bí mật")
			}
			body := code(s.Content)
			if h, p := strings.Count(body, collectors.Host), strings.Count(body, collectors.Port); h != 1 || p != 1 {
				t.Errorf("ngoài chú thích có %d chỗ %s và %d chỗ %s, muốn mỗi thứ đúng một", h, collectors.Host, p, collectors.Port)
			}
			if token.MatchString(s.Content) {
				t.Error("mẫu có chuỗi trông như token thật")
			}
		})
	}
}

// TestRsyslog_INV01: mẫu rsyslog có bộ đệm đĩa, không bỏ dòng khi hàng đầy, thử lại mãi, gửi lại cả 401, 403, 404,
// giữ lô bị từ chối hẳn ra tệp, lô dưới trần, và đọc token từ biến chứ không bằng `cat`. Hai giá trị được đo ngày
// 29/12/2026 và bị giữ ở đây vì nhìn qua dễ "sửa cho chắc" rồi hỏng: input nào cũng phải có maxSubmitAtOnce="1" (mặc
// định mất khoảng 1.000 dòng khi kill -9), và syncQueueFiles "off" (bật thì chỉ còn vài trăm dòng mỗi giây).
func TestRsyslog_INV01(t *testing.T) {
	t.Parallel()
	body := code(sample(t, "rsyslog.conf").Content)
	// param đọc giá trị của một tham số RainerScript dạng ten="giá trị".
	param := func(name string) string {
		m := regexp.MustCompile(`(?:^|\s)` + regexp.QuoteMeta(name) + `="([^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Errorf("thiếu %s", name)
			return ""
		}
		return m[1]
	}
	for name, want := range map[string]string{
		"queue.type": "Disk", "queue.syncQueueFiles": "off", "queue.saveOnShutdown": "on",
		"queue.timeoutEnqueue": "86400000", "action.resumeRetryCount": "-1", "usehttps": "on",
	} {
		if got := param(name); got != want {
			t.Errorf("%s = %q, muốn %q", name, got, want)
		}
	}
	inputs := regexp.MustCompile(`(?m)^input\(([^)]*)\)`).FindAllStringSubmatch(body, -1)
	if len(inputs) == 0 {
		t.Error("mẫu không có input() nào")
	}
	for _, in := range inputs {
		if !strings.Contains(in[1], `maxSubmitAtOnce="1"`) {
			t.Errorf("input thiếu maxSubmitAtOnce=\"1\", kill -9 sẽ mất dòng đã đọc: %s", in[1])
		}
	}
	if param("errorfile") == "" {
		t.Error("lô bị từ chối hẳn không được giữ ở đâu")
	}
	for name, limit := range map[string]int{"batch.maxsize": wantRecords, "batch.maxbytes": maxBody} {
		if n, err := strconv.Atoi(param(name)); err != nil || n <= 0 || n > limit {
			t.Errorf("%s = %d (%v), muốn 1 tới %d", name, n, err, limit)
		}
	}
	retry := regexp.MustCompile(`httpretrycodes=\[([^\]]*)\]`).FindStringSubmatch(body)
	for _, status := range []string{"401", "403", "404", "429", "503"} {
		if retry == nil || !strings.Contains(retry[1], `"`+status+`"`) {
			t.Errorf("httpretrycodes thiếu %s: omhttp sẽ bỏ lô", status)
		}
	}
	if !strings.Contains(body, "httpheadervalue=`echo $SIEM_GO_AUTHORIZATION`") {
		t.Error("token phải đọc từ biến môi trường: `cat` giữ cả ký tự xuống dòng, header vỡ và lô bị 400")
	}
}

// TestVector_INV01: mẫu Vector đệm trên đĩa, đầy thì chặn, gửi lại cả 401, 403, 404, không đặt trần số lần thử, lô
// dưới trần.
func TestVector_INV01(t *testing.T) {
	t.Parallel()
	var cfg struct {
		DataDir string `yaml:"data_dir"`
		Sinks   map[string]struct {
			Type  string
			Batch struct {
				MaxBytes  int `yaml:"max_bytes"`
				MaxEvents int `yaml:"max_events"`
			}
			Buffer struct {
				Type     string
				WhenFull string `yaml:"when_full"`
			}
			Request       map[string]any
			RetryStrategy struct {
				Type        string
				StatusCodes []int `yaml:"status_codes"`
			} `yaml:"retry_strategy"`
		}
	}
	parseYAML(t, "vector.yaml", &cfg)
	sink, ok := cfg.Sinks["siem"]
	if !ok || sink.Type != "http" || cfg.DataDir == "" {
		t.Fatalf("muốn sink siem loại http và có data_dir, có %+v", cfg)
	}
	if sink.Buffer.Type != "disk" || sink.Buffer.WhenFull != "block" {
		t.Errorf("buffer = %+v, muốn disk và block", sink.Buffer)
	}
	if b := sink.Batch; b.MaxBytes <= 0 || b.MaxBytes >= maxBody || b.MaxEvents <= 0 || b.MaxEvents > wantRecords {
		t.Errorf("batch = %+v, muốn max_bytes dưới %d và max_events tối đa %d", b, maxBody, wantRecords)
	}
	if _, capped := sink.Request["retry_attempts"]; capped {
		t.Error("đặt retry_attempts là có lúc bỏ lô")
	}
	for _, status := range []int{401, 403, 404, 429, 503} {
		if !slices.Contains(sink.RetryStrategy.StatusCodes, status) {
			t.Errorf("retry_strategy thiếu %d: Vector sẽ bỏ lô", status)
		}
	}
}

// TestFluentBit_INV01: mẫu Fluent Bit gửi bằng đầu ra opentelemetry (đầu ra http không có trần lô), đệm trên đĩa,
// thử lại không giới hạn, giữ lô bị từ chối, và có bộ lọc đổi byte không phải UTF-8 trước khi gửi.
func TestFluentBit_INV01(t *testing.T) {
	t.Parallel()
	var cfg struct {
		Service  map[string]string
		Pipeline struct {
			Inputs, Filters, Outputs []map[string]string
		}
	}
	parseYAML(t, "fluent-bit.yaml", &cfg)
	if len(cfg.Pipeline.Outputs) != 1 || len(cfg.Pipeline.Inputs) != 1 || len(cfg.Pipeline.Filters) != 1 {
		t.Fatalf("muốn đúng một input, một filter, một output: %+v", cfg.Pipeline)
	}
	in, filter, out := cfg.Pipeline.Inputs[0], cfg.Pipeline.Filters[0], cfg.Pipeline.Outputs[0]
	for _, c := range []struct{ where, got, want string }{
		{"output.name", out["name"], "opentelemetry"},
		{"output.retry_limit", out["retry_limit"], "no_limits"},
		{"output.tls.verify", out["tls.verify"], "on"},
		{"input.storage.type", in["storage.type"], "filesystem"},
		{"input.skip_long_lines", in["skip_long_lines"], "on"},
		{"service.storage.keep.rejected", cfg.Service["storage.keep.rejected"], "on"},
		{"service.storage.sync", cfg.Service["storage.sync"], "full"},
		{"filter.name", filter["name"], "lua"},
		{"filter.call", filter["call"], "siem_utf8"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, muốn %q", c.where, c.got, c.want)
		}
	}
	if n, err := strconv.Atoi(out["batch_size"]); err != nil || n <= 0 || n > wantRecords {
		t.Errorf("batch_size = %q, muốn 1 tới %d", out["batch_size"], wantRecords)
	}
	if in["db"] == "" || cfg.Service["storage.path"] == "" {
		t.Error("thiếu db hay storage.path: khởi động lại thì đọc lại từ đầu hay mất bộ đệm")
	}
}

// TestFluentBitWindows_INV01: mẫu cho Windows giữ cùng những điều về độ bền như mẫu Linux, và gửi đúng chuỗi XML mà
// parser windows đọc. Mẫu này chưa chạy trên Windows nên không nằm trong Samples (trang nguồn chỉ hiện mẫu đã
// thử); bài đọc thẳng tệp.
func TestFluentBitWindows_INV01(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("fluent-bit-windows.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Service  map[string]string
		Pipeline struct{ Inputs, Outputs []map[string]string }
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Pipeline.Inputs) != 1 || len(cfg.Pipeline.Outputs) != 1 {
		t.Fatalf("muốn đúng một input, một output: %+v", cfg.Pipeline)
	}
	in, out := cfg.Pipeline.Inputs[0], cfg.Pipeline.Outputs[0]
	for _, c := range []struct{ where, got, want string }{
		{"input.name", in["name"], "winevtlog"},
		{"input.channels", in["channels"], "Security,Microsoft-Windows-Sysmon/Operational," +
			"Microsoft-Windows-PowerShell/Operational,Windows PowerShell,System"},
		{"input.ignore_missing_channels", in["ignore_missing_channels"], "true"},
		{"input.render_event_as_xml", in["render_event_as_xml"], "true"},
		{"input.storage.type", in["storage.type"], "filesystem"},
		{"output.name", out["name"], "opentelemetry"},
		{"output.logs_body_key", out["logs_body_key"], "System"},
		{"output.retry_limit", out["retry_limit"], "no_limits"},
		{"output.tls.verify", out["tls.verify"], "on"},
		{"service.storage.keep.rejected", cfg.Service["storage.keep.rejected"], "on"},
		{"service.storage.sync", cfg.Service["storage.sync"], "full"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, muốn %q", c.where, c.got, c.want)
		}
	}
	if n, err := strconv.Atoi(out["batch_size"]); err != nil || n <= 0 || n > wantRecords {
		t.Errorf("batch_size = %q, muốn 1 tới %d", out["batch_size"], wantRecords)
	}
	if in["db"] == "" || !strings.Contains(string(raw), "CHƯA THỬ TRÊN MÁY WINDOWS THẬT") {
		t.Error("thiếu db, hay tệp không còn nói nó chưa thử trên Windows")
	}
}

// TestOTel_INV01: mẫu Collector đệm trên đĩa có fsync, không bỏ dữ liệu theo giờ hay khi đầy, không có processor giữ
// dữ liệu trong RAM, và lô xấu nhất (mọi byte hỏng, mỗi byte thành 3) vẫn dưới trần của cửa nhận.
func TestOTel_INV01(t *testing.T) {
	t.Parallel()
	type retry struct {
		MaxElapsedTime *int `yaml:"max_elapsed_time"`
	}
	var cfg struct {
		Extensions struct {
			FileStorage struct{ Fsync bool } `yaml:"file_storage"`
		}
		Receivers struct {
			FileLog struct {
				Storage    string
				MaxLogSize string `yaml:"max_log_size"`
				Retry      retry  `yaml:"retry_on_failure"`
			} `yaml:"file_log"`
		}
		Exporters struct {
			OTLP struct {
				Retry retry `yaml:"retry_on_failure"`
				Queue struct {
					Storage         string
					BlockOnOverflow bool `yaml:"block_on_overflow"`
					Batch           struct {
						Sizer   string
						MaxSize int `yaml:"max_size"`
					}
				} `yaml:"sending_queue"`
			} `yaml:"otlp_http"`
		}
		Service struct {
			Pipelines map[string]map[string][]string
		}
	}
	parseYAML(t, "otelcol.yaml", &cfg)
	receiver, exporter := cfg.Receivers.FileLog, cfg.Exporters.OTLP
	if !cfg.Extensions.FileStorage.Fsync || receiver.Storage != "file_storage" || exporter.Queue.Storage != "file_storage" {
		t.Error("chỗ đọc dở và hàng gửi phải ở file_storage có fsync")
	}
	for where, r := range map[string]retry{"receiver": receiver.Retry, "exporter": exporter.Retry} {
		if r.MaxElapsedTime == nil || *r.MaxElapsedTime != 0 {
			t.Errorf("%s: max_elapsed_time phải là 0, không thì Collector bỏ dữ liệu sau một hạn", where)
		}
	}
	if !exporter.Queue.BlockOnOverflow {
		t.Error("block_on_overflow phải bật, không thì hàng đầy là bỏ")
	}
	for name, p := range cfg.Service.Pipelines {
		if len(p["processors"]) != 0 {
			t.Errorf("pipeline %s có processor %v: processor batch giữ dữ liệu chỉ trong RAM", name, p["processors"])
		}
	}
	batch := exporter.Queue.Batch
	if batch.Sizer != "items" || batch.MaxSize <= 0 || batch.MaxSize > wantRecords || batch.MaxSize > maxRecords {
		t.Fatalf("batch = %+v, muốn sizer items và max_size tối đa %d", batch, wantRecords)
	}
	kib, err := strconv.Atoi(strings.TrimSuffix(receiver.MaxLogSize, "KiB"))
	if err != nil || kib <= 0 {
		t.Fatalf("max_log_size = %q, bài này đọc dạng <số>KiB", receiver.MaxLogSize)
	}
	// Collector đổi mỗi byte không phải UTF-8 thành ký tự thay thế U+FFFD, dài 3 byte.
	if worst := batch.MaxSize * kib * 1024 * 3; worst >= maxBody {
		t.Errorf("lô xấu nhất %d byte (%d bản ghi × %d KiB × 3), không dưới trần %d: cả lô bị 413 và mất", worst, batch.MaxSize, kib, maxBody)
	}
}
