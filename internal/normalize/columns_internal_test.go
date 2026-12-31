package normalize

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
)

// TestColumns_FileSHA256: cột file_sha256 lấy băm của tệp trong sự kiện, không có thì của tệp chạy của tiến trình; không
// có băm nào thì rỗng (ADR-0061, LLD 14 mục 3.3).
func TestColumns_FileSHA256(t *testing.T) {
	t.Parallel()
	file, running := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	other := []ocsf.Fingerprint{{Algorithm: "MD5", AlgorithmID: 1, Value: "c02e1b5b11b128a38568f167ff321c07"}}
	tests := []struct {
		name string
		ev   *ocsf.Event
		want string
	}{
		{"không có tệp", &ocsf.Event{}, ""},
		{"tệp của sự kiện", &ocsf.Event{File: &ocsf.File{Hashes: ocsf.SHA256(file)}}, file},
		{"tệp chạy của tiến trình", &ocsf.Event{Process: &ocsf.Process{File: &ocsf.File{Hashes: ocsf.SHA256(running)}}}, running},
		{"cả hai: tệp của sự kiện", &ocsf.Event{
			File: &ocsf.File{Hashes: ocsf.SHA256(file)}, Process: &ocsf.Process{File: &ocsf.File{Hashes: ocsf.SHA256(running)}},
		}, file},
		{"tệp không băm thì lấy của tiến trình", &ocsf.Event{
			File: &ocsf.File{Path: "/tmp/x"}, Process: &ocsf.Process{File: &ocsf.File{Hashes: ocsf.SHA256(running)}},
		}, running},
		{"thuật toán khác bị bỏ", &ocsf.Event{File: &ocsf.File{Hashes: other}}, ""},
		{"tiến trình không có tệp", &ocsf.Event{Process: &ocsf.Process{Name: "sh"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := columns(tt.ev).GetFileSha256(); got != tt.want {
				t.Errorf("file_sha256 = %q, muốn %q", got, tt.want)
			}
		})
	}
}
