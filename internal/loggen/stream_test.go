package loggen

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// streamOf đẩy các bản ghi cho sẵn qua Stream rồi trả byte đã ghi và ground truth.
func streamOf(t *testing.T, framing Framing, recs ...Record) (out, truth string) {
	t.Helper()
	in := make(chan Record, len(recs))
	for _, r := range recs {
		in <- r
	}
	close(in)
	var w, tw bytes.Buffer
	if _, err := Stream(&w, &tw, Raw{}, framing, in); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	return w.String(), tw.String()
}

func TestStream_Framing(t *testing.T) {
	t.Parallel()
	recs := []Record{
		{Tenant: "acme", Kind: KindSSHD, Message: "ok"},
		{Tenant: "acme", Kind: KindSSHD, Message: "xin chào"}, // 8 ký tự nhưng 9 byte UTF-8 ("ò" chiếm 2): độ dài tính theo byte
	}
	tests := []struct {
		name    string
		framing Framing
		want    string
	}{
		{name: "LF", framing: FramingLF, want: "ok\nxin chào\n"},
		// RFC 5425 mục 4.3: SYSLOG-FRAME = MSG-LEN SP SYSLOG-MSG, MSG-LEN là số byte.
		{name: "octet-counting", framing: FramingOctetCounting, want: "2 ok9 xin chào"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := streamOf(t, tt.framing, recs...)
			if got != tt.want {
				t.Errorf("Stream(%s) = %q, muốn %q", tt.name, got, tt.want)
			}
		})
	}
}

func TestStream_GroundTruth(t *testing.T) {
	t.Parallel()
	ts := time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC)
	_, truth := streamOf(t, FramingOctetCounting,
		Record{Time: ts, Tenant: "acme", Host: "h1", Kind: KindSSHD, Message: "nền"},
		Record{Time: ts, Tenant: "acme", Host: "h1", Kind: KindSSHD, Scenario: "ssh-bruteforce", Message: "tấn công"},
	)
	want := `{"time":"2026-12-13T01:02:03Z","tenant":"acme","host":"h1","kind":"sshd","scenario":"ssh-bruteforce"}` + "\n"
	if diff := cmp.Diff(want, truth); diff != "" {
		t.Errorf("ground truth lệch (-muốn +nhận):\n%s", diff)
	}
}
