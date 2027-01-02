package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/loggen"
)

// TestCheckDestFlags: mỗi đích có bộ cờ riêng. Thiếu cờ bắt buộc hay đặt cờ của đích khác thì dừng
// với lỗi nêu đúng cờ, trước khi đọc tệp hay mở kết nối.
func TestCheckDestFlags(t *testing.T) {
	t.Parallel()
	full := loggen.TLSFiles{Cert: "c.crt", Key: "c.key", CA: "ca.crt"}
	const url = "https://127.0.0.1:8444/ingest"
	tests := []struct {
		name    string
		flags   destFlags
		wantErr []string // mọi chuỗi phải có trong lỗi; nil = không lỗi
	}{
		{name: "ghi stdout", flags: destFlags{out: "-"}},
		{name: "ghi tệp", flags: destFlags{out: "/tmp/x.log"}},
		{name: "gửi mạng đủ tệp", flags: destFlags{addr: "localhost:6514", out: "-", tls: full}},
		{name: "gửi HTTP", flags: destFlags{url: url, tokenFile: "t", out: "-"}},
		{
			name:  "gửi HTTP đủ cờ",
			flags: destFlags{url: url, tokenFile: "t", caFile: "ca.crt", out: "-", set: map[string]bool{"batch": true, "resend": true}},
		},
		{
			name:    "thiếu cert",
			flags:   destFlags{addr: "localhost:6514", out: "-", tls: loggen.TLSFiles{Key: "c.key", CA: "ca.crt"}},
			wantErr: []string{"-tls-cert"},
		},
		{
			name:    "thiếu key và CA",
			flags:   destFlags{addr: "localhost:6514", out: "-", tls: loggen.TLSFiles{Cert: "c.crt"}},
			wantErr: []string{"-tls-key", "-tls-ca"},
		},
		{
			name: "thiếu cả ba", flags: destFlags{addr: "localhost:6514", out: "-"},
			wantErr: []string{"-tls-cert", "-tls-key", "-tls-ca"},
		},
		{
			name: "-addr cùng -out", flags: destFlags{addr: "localhost:6514", out: "/tmp/x.log", tls: full},
			wantErr: []string{"-addr", "-out"},
		},
		{
			name: "cờ TLS không có -addr", flags: destFlags{out: "-", tls: loggen.TLSFiles{Cert: "c.crt"}},
			wantErr: []string{"-addr"},
		},
		{
			name: "-ledger không có -url", flags: destFlags{out: "-", set: map[string]bool{"ledger": true}},
			wantErr: []string{"-ledger", "-url"},
		},
		{
			name: "-url thiếu token", flags: destFlags{url: url, out: "-"},
			wantErr: []string{"-token-file"},
		},
		{
			name: "-url cùng -addr", flags: destFlags{url: url, tokenFile: "t", addr: "localhost:6514", out: "-"},
			wantErr: []string{"-url", "-addr"},
		},
		{
			name: "-url cùng -out", flags: destFlags{url: url, tokenFile: "t", out: "/tmp/x.log"},
			wantErr: []string{"-url", "-out"},
		},
		{
			name: "-url cùng cờ TLS của syslog", flags: destFlags{url: url, tokenFile: "t", out: "-", tls: loggen.TLSFiles{CA: "ca.crt"}},
			wantErr: []string{"-tls-ca", "-ca-file"},
		},
		{name: "-token-file không có -url", flags: destFlags{tokenFile: "t", out: "-"}, wantErr: []string{"-url"}},
		{name: "-ca-file không có -url", flags: destFlags{caFile: "ca.crt", out: "-"}, wantErr: []string{"-url"}},
		{
			name: "-resend không có -url", flags: destFlags{out: "-", set: map[string]bool{"resend": true}},
			wantErr: []string{"-resend", "-url"},
		},
		{name: "-no-retry", flags: destFlags{url: url, tokenFile: "t", out: "-", noRetry: true, resend: 1}},
		{
			name: "-no-retry không có -url", flags: destFlags{out: "-", noRetry: true, set: map[string]bool{"no-retry": true}},
			wantErr: []string{"-no-retry", "-url"},
		},
		{
			name: "-no-retry cùng -resend 2", flags: destFlags{url: url, tokenFile: "t", out: "-", noRetry: true, resend: 2},
			wantErr: []string{"-no-retry", "-resend"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			checkError(t, checkDestFlags(tt.flags), tt.wantErr)
		})
	}
}

// TestCheckScenarioFlags: -scenario-once không nhận cờ nào của traffic nền.
func TestCheckScenarioFlags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		once    string
		set     map[string]bool
		wantErr []string
	}{
		{name: "không dùng", set: map[string]bool{"rate": true}},
		{name: "một mình", once: "ssh-bruteforce", set: map[string]bool{"scenario-once": true, "seed": true}},
		{name: "kèm giờ", once: "ssh-bruteforce", set: map[string]bool{"scenario-start": true}},
		{name: "giờ mà không có kịch bản", set: map[string]bool{"scenario-start": true}, wantErr: []string{"-scenario-once"}},
		{name: "kèm -rate", once: "ssh-bruteforce", set: map[string]bool{"rate": true}, wantErr: []string{"-rate"}},
		{name: "kèm -duration", once: "ssh-bruteforce", set: map[string]bool{"duration": true}, wantErr: []string{"-duration"}},
		{name: "kèm -scenarios", once: "port-scan", set: map[string]bool{"scenarios": true}, wantErr: []string{"-scenarios"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			checkError(t, checkScenarioFlags(tt.once, tt.set), tt.wantErr)
		})
	}
}

// TestSelectOnce: giờ rỗng thành đầu phút hiện tại theo UTC, giờ khai được giữ nguyên, tên lạ và
// giờ sai là lỗi.
func TestSelectOnce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 16, 5, 42, 7, time.FixedZone("ICT", 7*3600))
	tests := []struct {
		name, scenario, start string
		want                  time.Time
		wantErr               []string
	}{
		{name: "giờ rỗng", scenario: "ssh-bruteforce", want: time.Date(2026, 12, 24, 9, 5, 0, 0, time.UTC)},
		{name: "giờ khai", scenario: "port-scan", start: "2026-12-24T09:00:00Z", want: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)},
		{name: "tên lạ", scenario: "sshd", wantErr: []string{"unknown scenario"}},
		{name: "giờ sai", scenario: "port-scan", start: "09:00", wantErr: []string{"-scenario-start"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sc, start, err := selectOnce(tt.scenario, tt.start, now)
			checkError(t, err, tt.wantErr)
			if tt.wantErr != nil {
				return
			}
			if sc.Name != tt.scenario || !start.Equal(tt.want) {
				t.Errorf("selectOnce() = %q, %v, muốn %q, %v", sc.Name, start, tt.scenario, tt.want)
			}
		})
	}
}

// TestNoRetry_Report: dòng tổng kết và mã thoát là thứ bài drill đọc. failed có mặt cả khi bằng 0 để "không lỗi" khác
// "quên bật cờ"; không bật cờ thì dòng tổng kết y như trước.
func TestNoRetry_Report(t *testing.T) {
	t.Parallel()
	clean := loggen.HTTPStats{Batches: 9, Requests: 9}
	dirty := loggen.HTTPStats{Batches: 6, Requests: 9, Failed: 3, FailedBy: map[string]int{"connect": 2, "5xx": 1}}
	common := func(batches int) []any { return []any{"batches", batches, "requests", 9, "retries", 0} }
	tests := []struct {
		name    string
		st      loggen.HTTPStats
		noRetry bool
		want    []any
	}{
		{name: "không bật cờ", st: clean, want: common(9)},
		{name: "không lỗi", st: clean, noRetry: true, want: append(common(9), "failed", 0)},
		{name: "có lỗi", st: dirty, noRetry: true, want: append(common(6), "failed", 3, "failed.5xx", 1, "failed.connect", 2)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := httpAttrs(tt.st, tt.noRetry); !slices.Equal(got, tt.want) {
				t.Errorf("httpAttrs() = %v, muốn %v", got, tt.want)
			}
		})
	}
	if got := exitCode(fmt.Errorf("%w: 3 of 9", errRequestsFailed)); got != 3 {
		t.Errorf("mã thoát khi có yêu cầu lỗi = %d, muốn 3", got)
	}
	if got := exitCode(errors.New("unknown source")); got != 1 {
		t.Errorf("mã thoát của lỗi khác = %d, muốn 1", got)
	}
}

// checkError so lỗi với danh sách chuỗi phải có; wantErr nil nghĩa là không được lỗi.
func checkError(t *testing.T, err error, wantErr []string) {
	t.Helper()
	if wantErr == nil {
		if err != nil {
			t.Fatalf("lỗi = %v, muốn nil", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("lỗi = nil, muốn lỗi chứa %q", wantErr)
	}
	for _, w := range wantErr {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("lỗi = %q, muốn chứa %q", err, w)
		}
	}
}
