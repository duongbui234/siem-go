package content_test

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/gate"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
)

// TestContent_ClasslessTimeFromLine: mỗi ca lớp 0 đặt time (ADR-0065) của parser đi kèm có ít nhất một mẫu mà giờ nêu khác
// giờ của header syslog. Cổng kiểm chỉ đòi khác giờ nhận, nên một set.time trỏ nhầm trường vẫn lọt cổng khi mẫu chép giờ
// header làm giờ sự kiện; mẫu có hai giờ khác nhau thì không.
func TestContent_ClasslessTimeFromLine(t *testing.T) {
	t.Parallel()
	files, err := content.Parsers.ReadDir("parsers")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		checked += checkClasslessTime(t, strings.TrimSuffix(file.Name(), ".yaml"))
	}
	// Đi nhầm hay mất hết ca thì không ca nào được soát và bài xanh vô nghĩa. Suricata có hai, FortiGate, CEF, LEEF, auditd
	// mỗi parser một.
	if checked < 6 {
		t.Errorf("chỉ soát %d ca lớp 0 đặt time", checked)
	}
}

// checkClasslessTime soát các ca lớp 0 đặt time của parser id và trả số ca đã thấy. Ca không mẫu nào rơi vào đã bị cổng 4
// bắt, nên ở đây chỉ xét ca có mẫu.
func checkClasslessTime(t *testing.T, id string) int {
	t.Helper()
	src, err := content.Parsers.ReadFile("parsers/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	program, err := decl.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := content.Parsers.ReadFile("parsers/samples/" + id + ".ndjson")
	if err != nil {
		t.Fatal(err)
	}
	samples, err := gate.ParseSamples(raw)
	if err != nil {
		t.Fatal(err)
	}
	differs := map[string]bool{} // nhánh ca đặt time → có mẫu khác giờ header
	for _, s := range samples {
		var branch string
		payload, _ := program.Mask([]byte(s.Line))
		in := parsers.Input{Payload: payload, Location: time.UTC, ReceivedAt: s.ReceivedAt}
		if _, err := program.Trace(t.Context(), in, func(b string) {
			if timed, ok := program.CaseOf(b); ok && timed {
				branch = b
			}
		}); err != nil || branch == "" {
			continue
		}
		differs[branch] = differs[branch] || headerDiffers(s, payload)
	}
	for branch, ok := range differs {
		if !ok {
			t.Errorf("parser %s: %s đặt time mà không mẫu nào có giờ dòng khác giờ header", id, branch)
		}
	}
	return len(differs)
}

// headerDiffers báo mẫu s có header syslog mang giờ, và giờ sự kiện mà mẫu nêu khác giờ đó.
func headerDiffers(s gate.Sample, payload []byte) bool {
	stated, ok := s.Event["time"].(string)
	if !ok || syslog.Detect(payload) == 0 {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, stated)
	if err != nil {
		return false
	}
	msg, err := syslog.Parse(payload, time.UTC, s.ReceivedAt)
	return err == nil && !msg.Time.IsZero() && !msg.Time.Equal(at)
}
