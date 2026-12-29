package decl_test

import (
	"testing"

	"github.com/duongbui234/siem-go/content"
)

// BenchmarkParser đo riêng phần parser của sshd đi kèm trên ba dạng dòng: số nền để thấy một thay đổi của bộ chạy làm
// đường nóng chậm đi (F-05). Số so với bản viết bằng Go đã xoá nằm ở LLD 11 mục 3.0.
func BenchmarkParser(b *testing.B) {
	lines := map[string]string{
		"rfc5424_failed":   `<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 zone="dmz"] Failed password for invalid user admin from 45.9.1.2 port 51234 ssh2`,
		"rfc3164_accepted": `<86>Nov 25 09:15:12 acme-bastion-01 sshd[2211]: Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2: ED25519 SHA256:AbCdEf0123456789AbCdEf0123456789AbCdEf01234`,
		"rfc5424_other":    `<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 2217 - - pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)`,
	}
	src, err := content.Parsers.ReadFile("parsers/sshd.yaml")
	if err != nil {
		b.Fatal(err)
	}
	program := compile(b, string(src))
	for name, line := range lines {
		b.Run(name, func(b *testing.B) {
			in := input(line)
			b.SetBytes(int64(len(line)))
			b.ReportAllocs()
			for b.Loop() {
				_, _ = program.Parse(b.Context(), in) // dòng "other" trả lỗi cú pháp là đúng
			}
		})
	}
}
