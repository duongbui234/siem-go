//go:build integration

package e2e_test

import (
	"strings"
	"testing"
	"time"
)

// TestE2E_ProbeFindsItsOwnEvent: token từ `siemctl smoke setup` đưa cho jobs, và sự kiện thử đi hết đường thật: cửa HTTP có TLS, Kafka, normalizer, ClickHouse, rồi jobs tìm lại đúng nó. Hai bên tính event_id riêng nhau, nên đây là bài duy nhất biết chúng còn khớp: lệch nhau thì mọi sự kiện thử đều bị coi là trễ.
func TestE2E_ProbeFindsItsOwnEvent(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	token, _ := in.siemctl(t, "smoke", "setup")
	run := in.start(t)

	// Tiến trình jobs thứ hai, vì cổng nhận của tiến trình đầu do hệ điều hành chọn: chỉ sau khi nó chạy mới biết địa chỉ.
	probing := *in
	probing.env = append(append([]string{}, in.env...),
		"SIEM_PROBE_URL=https://"+run.http+"/ingest", "SIEM_PROBE_CA_FILE="+in.pki.CAFile, "SIEM_PROBE_TOKEN="+token, "SIEM_STATE_DIR="+t.TempDir())
	jobs := probing.startTarget(t, "jobs")

	const found = `siem_probe_total{result="ok"} `
	var body string
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		if _, body = jobs.get(t, "/metrics"); strings.Contains(body, found) && !strings.Contains(body, found+"0\n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sau 90 giây chưa tìm thấy sự kiện thử nào:\n%s", grepLines(body, "siem_probe"))
		}
	}
	for _, bad := range []string{"refused", "late"} {
		if want := `siem_probe_total{result="` + bad + `"} 0`; !strings.Contains(body, want) {
			t.Errorf("muốn %s:\n%s", want, grepLines(body, "siem_probe"))
		}
	}
	rows := run.rows(t, "SELECT DISTINCT concat(parser, '|', parse_error) FROM events WHERE source_id = 'smoke'")
	if len(rows) != 1 || rows[0] != "syslog5424|" {
		t.Errorf("sự kiện thử trong kho: %q, muốn parser syslog5424 đọc được nó", rows)
	}
	if out, _ := in.siemctl(t, "smoke", "status"); !strings.Contains(out, "nhận: 100,00%") || !strings.Contains(out, "0 lần trễ") {
		t.Errorf("smoke status:\n%s", out)
	}
}

// grepLines trả các dòng của body chứa sub.
func grepLines(body, sub string) string {
	var out strings.Builder
	for line := range strings.Lines(body) {
		if strings.Contains(line, sub) {
			out.WriteString(line)
		}
	}
	return out.String()
}
