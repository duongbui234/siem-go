package install

import (
	"strings"
	"testing"
)

// TestBackupPlaces_Warning: thiếu thứ nào thì câu nói đúng thứ đó; đủ cả hai mới im.
func TestBackupPlaces_Warning(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		places BackupPlaces
		want   string
	}{
		{name: "không có gì", want: "mất máy là mất hết"},
		{name: "chỉ sự kiện", places: BackupPlaces{Events: true}, want: "PostgreSQL chưa được"},
		{name: "chỉ PostgreSQL", places: BackupPlaces{Database: true}, want: "sự kiện chưa được"},
		{name: "đủ", places: BackupPlaces{Database: true, Events: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.places.Warning()
			if (tt.want == "") != (got == "") || !strings.Contains(got, tt.want) {
				t.Errorf("Warning = %q, muốn chứa %q", got, tt.want)
			}
		})
	}
}
