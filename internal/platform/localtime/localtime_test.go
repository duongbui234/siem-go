package localtime_test

import (
	"errors"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// TestLoad: chưa khai là UTC, tên IANA đọc được, còn tên lạ và tên chỉ về giờ của chính máy đang chạy bị từ chối.
func TestLoad(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 2, 6, 0, 0, time.UTC)
	for name, tt := range map[string]struct {
		zone, want string
		err        error
	}{
		"chưa khai":       {zone: "", want: "28/12 02:06 +00:00"},
		"UTC":             {zone: "UTC", want: "28/12 02:06 +00:00"},
		"Việt Nam":        {zone: "Asia/Ho_Chi_Minh", want: "28/12 09:06 +07:00"},
		"nửa giờ":         {zone: "Asia/Kolkata", want: "28/12 07:36 +05:30"},
		"âm, qua ngày cũ": {zone: "America/New_York", want: "27/12 21:06 -05:00"},
		"tên lạ":          {zone: "Asia/Sai_Gon_Moi", err: localtime.ErrUnknownZone},
		"sai chữ hoa":     {zone: "asia/ho_chi_minh", err: localtime.ErrUnknownZone},
		"giờ của máy":     {zone: "Local", err: localtime.ErrUnknownZone},
		"tệp của máy":     {zone: "localtime", err: localtime.ErrUnknownZone},
		"đường dẫn":       {zone: "../zoneinfo/UTC", err: localtime.ErrUnknownZone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			loc, err := localtime.Load(tt.zone)
			if !errors.Is(err, tt.err) {
				t.Fatalf("Load(%q) = %v, muốn %v", tt.zone, err, tt.err)
			}
			if tt.err != nil {
				return
			}
			if got := localtime.Format(at, loc); got != tt.want {
				t.Errorf("Format = %q, muốn %q", got, tt.want)
			}
		})
	}
}

// TestFormat_DaylightSaving: độ lệch là của đúng thời điểm đó, không phải của hôm nay: một giờ lặp hai lần khi lùi
// đồng hồ vẫn phân biệt được.
func TestFormat_DaylightSaving(t *testing.T) {
	t.Parallel()
	loc, err := localtime.Load("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC) // Mỹ lùi đồng hồ lúc 06:00 UTC ngày này
	for at, want := range map[time.Time]string{
		first:                "01/11 01:30 -04:00",
		first.Add(time.Hour): "01/11 01:30 -05:00",
	} {
		if got := localtime.Format(at, loc); got != want {
			t.Errorf("Format(%s) = %q, muốn %q", at.Format(time.RFC3339), got, want)
		}
	}
}

// TestZone: chỗ chỉ để hiện thì tên hỏng thành UTC, và độ lệch +00:00 nói rõ điều đó.
func TestZone(t *testing.T) {
	t.Parallel()
	if got := localtime.Zone("khong/co"); got != time.UTC {
		t.Errorf("Zone = %v, muốn UTC", got)
	}
}
