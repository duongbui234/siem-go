package sshd_test

import (
	"testing"
	"time"

	"github.com/duongbui234/mini-siem/internal/normalize/parsers"
	"github.com/duongbui234/mini-siem/internal/normalize/parsers/sshd"
)

// Golden và điểm hỏng của parser kiểm ở seam Normalizer.Process (internal/normalize).
// Ở đây chỉ có benchmark: số nền cho F-05 (06-5 mục 2.3), bật chặn CI ở Phase 3.
//
// Số đo 13/12/2026 trên máy dev (go1.27.5, amd64), xem Comments của ticket 05.
func BenchmarkParse(b *testing.B) {
	lines := map[string]string{
		"rfc5424_failed":   `<86>1 2026-11-25T09:15:02.123456+07:00 acme-bastion-01 sshd 2211 sshd [siem@32473 tenant="acme"] Failed password for invalid user admin from 45.9.1.2 port 51234 ssh2`,
		"rfc3164_accepted": `<86>Nov 25 09:15:12 acme-bastion-01 sshd[2211]: Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2: ED25519 SHA256:AbCdEf0123456789AbCdEf0123456789AbCdEf01234`,
		"rfc5424_other":    `<86>1 2026-11-25T02:15:15Z acme-bastion-01 sshd 2217 - - pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)`,
	}
	loc, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		b.Fatalf("LoadLocation: %v", err)
	}
	recv := time.Date(2026, 11, 25, 2, 20, 0, 0, time.UTC)
	for name, line := range lines {
		b.Run(name, func(b *testing.B) {
			in := parsers.Input{Payload: []byte(line), Location: loc, ReceivedAt: recv}
			b.SetBytes(int64(len(line)))
			b.ReportAllocs()
			for b.Loop() {
				_, _ = sshd.Parser{}.Parse(b.Context(), in) // dòng "other" trả lỗi cú pháp là đúng
			}
		})
	}
}
