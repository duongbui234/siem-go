package ids

import "testing"

// Năm fixture của 06-1 mục 3.1 kiểm cách cắt 16 byte cho mọi kênh, kể cả kênh chưa có
// hàm dựng ở Phase 1 (http, seq, ext-cef thêm ở ticket của kênh đó).
func TestEventIDFixtures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"syslog bản ghi 0", "siem-v1|syslog|acme|web01|0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b|0", "675b1b9cc1722078e1e30a469d45718f"},
		{"syslog bản ghi 1", "siem-v1|syslog|acme|web01|0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b|1", "7a3ebf03f6aa886d3934265786474460"},
		{"http", "siem-v1|http|acme|fw-edge|batch-20261125-0001|3", "d9076d6d478e8bd90617bd689717c86f"},
		{"seq", "siem-v1|seq|globex|dc01|7|42", "3c1375cd2089658ab1192e5aefa4f44b"},
		{"ext-cef", "siem-v1|ext-cef|acme|ext-edr|CEF:0|ACME|EXT EDR|1.0.0|ext-r-0142|Encoded PowerShell command|8|externalId=a1b2c3d4e5f60718 rt=1795600931482", "efe831970ff13e853a505d3408a22618"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := EventID(sum16(tt.input)).String(); got != tt.want {
				t.Errorf("sum16(%q) = %s, muốn %s", tt.input, got, tt.want)
			}
		})
	}
}
