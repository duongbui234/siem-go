package decl_test

import (
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/sshd"
)

// BenchmarkParser so bản khai báo với bản Go trên đúng những dòng của benchmark cũ (F-05).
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
	program, err := decl.Compile(src)
	if err != nil {
		b.Fatal(err)
	}
	loc, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		b.Fatal(err)
	}
	recv := time.Date(2026, 11, 25, 2, 20, 0, 0, time.UTC)
	for name, line := range lines {
		for _, p := range []struct {
			kind   string
			parser parsers.Parser
		}{{"go", sshd.Parser{}}, {"yaml", program}} {
			b.Run(name+"/"+p.kind, func(b *testing.B) {
				in := parsers.Input{Payload: []byte(line), Location: loc, ReceivedAt: recv}
				b.ReportAllocs()
				for b.Loop() {
					_, _ = p.parser.Parse(b.Context(), in)
				}
			})
		}
	}
}
