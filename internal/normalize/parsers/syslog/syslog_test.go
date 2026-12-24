package syslog_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/syslog"
)

// header là phần header đọc được của một dòng, giờ ở dạng chữ để so.
type header struct {
	Format              syslog.Format
	Time, Host, App, ID string
	Msg                 string
}

// parse đọc line với múi giờ loc và lúc nhận at.
func parse(t *testing.T, line string, loc *time.Location, at time.Time) (header, error) {
	t.Helper()
	m, err := syslog.Parse([]byte(line), loc, at)
	if err != nil {
		return header{}, err
	}
	return header{
		Format: m.Format, Time: m.Time.UTC().Format(time.RFC3339Nano),
		Host: m.Hostname, App: m.AppName, ID: m.ProcID, Msg: string(m.Msg),
	}, nil
}

// Họ RFC 3164 gồm cả dạng không có PRI và giờ RFC 3339: đó là thứ rsyslog ghi ra tệp và bộ chuyển log
// đọc lại. Ubuntu 24.04 mặc định ghi giờ RFC 3339.
func TestParse_FileFormats(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	saigon := time.FixedZone("+07", 7*3600)
	want := header{
		Format: syslog.Format3164, Time: "2026-12-24T02:01:12Z",
		Host: "bastion", App: "sshd", ID: "811", Msg: "hi",
	}
	iso := want
	iso.Time = "2026-12-24T02:01:12.324702Z"
	for _, tt := range []struct {
		name, line string
		want       header
	}{
		{name: "BSD có PRI", line: "<86>Dec 24 09:01:12 bastion sshd[811]: hi", want: want},
		{name: "BSD không PRI", line: "Dec 24 09:01:12 bastion sshd[811]: hi", want: want},
		{name: "RFC 3339 không PRI", line: "2026-12-24T09:01:12.324702+07:00 bastion sshd[811]: hi", want: iso},
		{name: "RFC 3339 có PRI", line: "<86>2026-12-24T09:01:12.324702+07:00 bastion sshd[811]: hi", want: iso},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parse(t, tt.line, saigon, at)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("header (-muốn +nhận):\n%s", diff)
			}
		})
	}
	for name, line := range map[string]string{
		"chữ thường":             "myapp: request finished",
		"tên tháng mà không giờ": "May I help you: no",
		"giờ RFC 3339 hỏng":      "2026-12-24Tbad bastion sshd: hi",
		"chỉ có giờ":             "2026-12-24T09:01:12Z",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := parse(t, line, saigon, at); !errors.Is(err, parsers.ErrSyntax) {
				t.Errorf("Parse(%q) = %v, muốn ErrSyntax", line, err)
			}
		})
	}
}

// Giờ kiểu BSD không có năm: lấy năm cho ra thời điểm gần lúc nhận nhất. Máy sai đồng hồ cho ra giờ
// lệch đúng chừng đó, thay vì bị đẩy lùi cả một năm mà không ai thấy (T-28).
func TestParse_GuessesNearestYear_T28(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, stamp string
		at          time.Time
		want        string
	}{
		{name: "cùng ngày", stamp: "Nov 25 09:00:00", at: time.Date(2026, 11, 25, 9, 0, 1, 0, time.UTC), want: "2026-11-25T09:00:00Z"},
		{name: "31/12 nhận ngày 1/1", stamp: "Dec 31 23:59:59", at: time.Date(2027, 1, 1, 0, 0, 5, 0, time.UTC), want: "2026-12-31T23:59:59Z"},
		{name: "1/1 của máy chạy nhanh, nhận ngày 31/12", stamp: "Jan  1 00:01:00", at: time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC), want: "2027-01-01T00:01:00Z"},
		{name: "máy chạy nhanh hai ngày", stamp: "Nov 27 09:00:00", at: time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC), want: "2026-11-27T09:00:00Z"},
		{name: "log gửi bù sau hai tháng", stamp: "Dec  1 09:00:00", at: time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC), want: "2026-12-01T09:00:00Z"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parse(t, "<86>"+tt.stamp+" h sshd: hi", time.UTC, tt.at)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got.Time != tt.want {
				t.Errorf("time = %s, muốn %s", got.Time, tt.want)
			}
		})
	}
}
