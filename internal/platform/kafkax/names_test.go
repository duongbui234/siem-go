package kafkax_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// TestNewNames: tên thật là tiền tố nối tên cố định; hai bản cài khác tiền tố không chung topic hay
// nhóm đọc nào. Giá trị mong đợi viết tay theo bảng topic của docs/kien-truc.md.
func TestNewNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		prefix    string
		want      kafkax.Names
		wantGroup string
	}{
		{
			prefix:    "",
			want:      kafkax.Names{IngestRaw: "ingest.raw", EventsNorm: "events.norm", Alert: "alert", IngestRawDLQ: "ingest.raw.dlq", EventsNormDLQ: "events.norm.dlq"},
			wantGroup: "normalizer",
		},
		{
			prefix:    "t7-",
			want:      kafkax.Names{IngestRaw: "t7-ingest.raw", EventsNorm: "t7-events.norm", Alert: "t7-alert", IngestRawDLQ: "t7-ingest.raw.dlq", EventsNormDLQ: "t7-events.norm.dlq"},
			wantGroup: "t7-normalizer",
		},
	}
	for _, tt := range tests {
		if diff := cmp.Diff(tt.want, kafkax.NewNames(tt.prefix)); diff != "" {
			t.Errorf("NewNames(%q) (-muốn +nhận):\n%s", tt.prefix, diff)
		}
		if got := kafkax.Group(tt.prefix, "normalizer"); got != tt.wantGroup {
			t.Errorf("Group(%q, normalizer) = %q, muốn %q", tt.prefix, got, tt.wantGroup)
		}
	}
}
