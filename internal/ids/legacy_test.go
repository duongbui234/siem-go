package ids_test

import (
	"errors"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/tenant/tenanttest"
)

// Giá trị mong đợi lấy từ 06-1 mục 3.1, 3.3 và 06-10 mục 2.4, tính lại độc lập bằng
// `printf '%s' "<chuỗi>" | sha256sum` (32 ký tự hex đầu với event_id, signal_id).
func TestLegacySyslogEventIDFixtures(t *testing.T) {
	t.Parallel()
	acme := tenanttest.New(t, "acme")
	tests := []struct {
		name  string
		index uint64
		want  string
	}{
		{name: "bản ghi 0", index: 0, want: "675b1b9cc1722078e1e30a469d45718f"},
		{name: "bản ghi 1", index: 1, want: "7a3ebf03f6aa886d3934265786474460"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ids.LegacySyslogEventID(acme, "web01", "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", tt.index)
			if err != nil {
				t.Fatalf("LegacySyslogEventID: %v", err)
			}
			if got.String() != tt.want {
				t.Errorf("LegacySyslogEventID(acme, web01, …, %d) = %s, muốn %s", tt.index, got, tt.want)
			}
		})
	}
}

func TestSignalIDFixtures(t *testing.T) {
	t.Parallel()
	acme := tenanttest.New(t, "acme")
	tests := []struct {
		name      string
		ruleID    string
		version   uint32
		entityKey string
		anchor    string
		want      string
	}{
		{
			name: "luật gộp, anchor là window_start", ruleID: "ssh-bruteforce", version: 3,
			entityKey: "ip:45.9.1.2", anchor: "2026-11-25T10:00:00Z",
			want: "1d681e0a9e21b93c6de8bfd7256392a7",
		},
		{
			name: "luật một sự kiện, anchor là event_id", ruleID: "ps-encoded", version: 2,
			entityKey: "host:ws-023", anchor: "675b1b9cc1722078e1e30a469d45718f",
			want: "c38bf2659d5989cf85186e659dbd2abb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ids.NewSignalID(acme, tt.ruleID, tt.version, tt.entityKey, tt.anchor)
			if err != nil {
				t.Fatalf("NewSignalID: %v", err)
			}
			if got.String() != tt.want {
				t.Errorf("NewSignalID(%s) = %s, muốn %s", tt.name, got, tt.want)
			}
		})
	}
}

func TestLegacyAlertIDFixture(t *testing.T) {
	t.Parallel()
	acme := tenanttest.New(t, "acme")
	// window_start ở múi giờ khác UTC vẫn phải ra cùng alert_id: công thức dùng RFC 3339 UTC.
	ict := time.FixedZone("ICT", 7*3600)
	start := time.Date(2026, 11, 25, 17, 0, 0, 0, ict)
	got, err := ids.LegacyAlertID(acme, "ssh-bruteforce", 3, "ip:45.9.1.2", start)
	if err != nil {
		t.Fatalf("LegacyAlertID: %v", err)
	}
	const want = "b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b"
	if got != want {
		t.Errorf("LegacyAlertID(acme, ssh-bruteforce, 3, ip:45.9.1.2, 10:00Z) = %s, muốn %s", got, want)
	}
}

// Thành phần chứa "|" làm chuỗi ghép mơ hồ: hai bộ đầu vào khác nhau ra cùng định danh.
func TestRejectsSeparatorInComponent(t *testing.T) {
	t.Parallel()
	acme := tenanttest.New(t, "acme")
	if _, err := ids.LegacySyslogEventID(acme, "web|01", "c", 0); !errors.Is(err, ids.ErrComponent) {
		t.Errorf("LegacySyslogEventID(source có |) lỗi = %v, muốn ErrComponent", err)
	}
	if _, err := ids.NewSignalID(acme, "r", 1, "user:a|b", "x"); !errors.Is(err, ids.ErrComponent) {
		t.Errorf("NewSignalID(entity có |) lỗi = %v, muốn ErrComponent", err)
	}
	if _, err := ids.LegacyAlertID(acme, "r|x", 1, "ip:1.2.3.4", time.Unix(0, 0)); !errors.Is(err, ids.ErrComponent) {
		t.Errorf("LegacyAlertID(rule có |) lỗi = %v, muốn ErrComponent", err)
	}
}

func BenchmarkLegacySyslogEventID(b *testing.B) {
	acme := tenanttest.New(b, "acme")
	for i := 0; b.Loop(); i++ {
		_, _ = ids.LegacySyslogEventID(acme, "web01", "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", uint64(i))
	}
}
