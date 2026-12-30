package rulesample_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// TestRun: dòng đi qua parser ra đúng các trường; mọi đường hỏng trả lỗi nói được vì sao mà không chép nội dung dòng.
func TestRun(t *testing.T) {
	t.Parallel()
	const failed = "<86>Dec  3 10:11:12 web-01 sshd[1022]: Failed password for root from 45.9.1.2 port 51234 ssh2"
	const audit = `{"seq":1,"at":"2026-12-30T03:00:00Z","actor":"admin","action":"auth.login","result":"denied","client_ip":"203.0.113.7"}`
	for _, tt := range []struct {
		name   string
		sample detect.RawSample
		want   map[string]string // trường → giá trị của dòng ra
		err    string            // đoạn phải có trong lỗi
	}{
		{
			name: "parser đi kèm", sample: detect.RawSample{Parser: "sshd", Line: failed},
			want: map[string]string{
				"class_uid": "3002", "status_id": "2", "src_endpoint.ip": "45.9.1.2", "user.name": "root",
				"source_id": "sample", "parser": "sshd", "unmapped.ssh_version": "ssh2",
			},
		},
		{
			name: "parser header viết bằng Go và nguồn tự khai",
			sample: detect.RawSample{
				Parser: "syslog5424", SourceID: "smoke", Line: "<14>1 2026-12-30T03:00:00.000Z may-thu siemctl - - - chao",
			},
			want: map[string]string{"device.hostname": "may-thu", "source_id": "smoke"},
		},
		{
			name: "dòng của bản sao kiểm toán", sample: detect.RawSample{Parser: rulesample.AuditParser, Line: audit},
			want: map[string]string{
				"class_uid": "3002", "status_id": "2", "src_endpoint.ip": "203.0.113.7", "user.name": "admin", "source_id": "audit",
			},
		},
		{name: "không có parser đó", sample: detect.RawSample{Parser: "khong-co", Line: failed}, err: "unknown parser"},
		{name: "parser không đọc được", sample: detect.RawSample{Parser: "sshd", Line: "khong phai syslog bi-mat"}, err: "cannot read this line"},
		{name: "không phải dòng kiểm toán", sample: detect.RawSample{Parser: rulesample.AuditParser, Line: failed}, err: "not a line of the audit copy"},
		{
			name:   "dòng kiểm toán không nhận nguồn khác",
			sample: detect.RawSample{Parser: rulesample.AuditParser, SourceID: "web-01", Line: audit}, err: "leave source_id out",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rows, err := rulesample.Run(tt.sample)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) || strings.Contains(err.Error(), "bi-mat") {
					t.Fatalf("lỗi = %v, muốn chứa %q và không chép dòng", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 {
				t.Fatalf("%d dòng, muốn 1", len(rows))
			}
			for name, want := range tt.want {
				if got := rows[0].Value(name); got != want {
					t.Errorf("%s = %q, muốn %q", name, got, want)
				}
			}
		})
	}
}
