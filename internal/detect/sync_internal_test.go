package detect

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// syncFile là tệp của luật id ở phiên bản version và chế độ mode, báo từ threshold lần đăng nhập hỏng.
func syncFile(id string, version int32, mode Mode, threshold int) string {
	return fmt.Sprintf(`id: %s
version: %d # chú thích giữ nguyên
name: Dò mật khẩu
severity: high
mode: %s
every: 1m
window: 5m
entity: [src_endpoint.ip]
query: "class_uid=3002 status_id=2 | stats count() as lan by src_endpoint.ip | where lan >= %d"
`, id, version, mode, threshold)
}

// parsedFile đọc source như ScanDir đọc tệp <id>.yaml.
func parsedFile(t *testing.T, source string) Rule {
	t.Helper()
	r, err := Parse("x.yaml", []byte(source))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	r.File = r.ID + ".yaml"
	return r
}

// stored là một dòng bảng của luật a, do Git quản hay không.
func stored(version int32, mode Mode, threshold int, managed bool) syncRow {
	return syncRow{ID: "a", Version: version, Mode: mode, Managed: managed, Source: syncFile("a", version, mode, threshold)}
}

// gone là row sau khi sync -prune đã gỡ nó.
func gone(row syncRow) syncRow {
	row.Removed = true
	return row
}

// TestPlanSync_RealtimeLimit_INV10: trần luật tức thời đang bật tính theo loại và chế độ sau khi áp kế hoạch: thêm một
// luật đang ghi nhận vào bảng đã đủ thì từ chối, thêm luật nháp thì được.
func TestPlanSync_RealtimeLimit_INV10(t *testing.T) {
	t.Parallel()
	rows := make([]syncRow, MaxRealtimeRules)
	for i := range rows {
		rows[i] = syncRow{ID: "r" + strconv.Itoa(i), Version: 1, Mode: ModeRecord, Realtime: true}
	}
	add := func(mode Mode) error {
		r := parsedFile(t, syncFile("moi", 1, mode, 10))
		r.Realtime = true
		_, err := planSync([]Rule{r}, rows, SyncOptions{})
		return err
	}
	if err := add(ModeRecord); err == nil || !strings.Contains(err.Error(), "that would make 2001 enabled realtime rules, the limit is 2000") {
		t.Errorf("thêm luật đang ghi nhận = %v, muốn từ chối vì trần", err)
	}
	if err := add(ModeDraft); err != nil {
		t.Errorf("thêm luật nháp = %v, muốn được", err)
	}
}

// summary viết kế hoạch thành một chuỗi mỗi việc: "việc mã bản-cũ>bản-mới chế-độ".
func summary(plan SyncPlan) []string {
	var out []string
	for _, c := range plan.Changes {
		s := fmt.Sprintf("%s %s %d>%d %s", c.Kind, c.ID, c.PreviousVersion, c.Version, c.Mode)
		if c.resumed {
			s += " resumed"
		}
		out = append(out, s)
	}
	for _, id := range plan.Kept {
		out = append(out, "kept "+id)
	}
	return out
}

// TestPlanSync: từng dòng của bảng ở LLD 11c mục 3.5, cho một tệp và một dòng cùng mã.
func TestPlanSync(t *testing.T) {
	t.Parallel()
	shipped := map[string]string{"a": syncFile("a", 1, ModeAlert, 10)}
	tests := []struct {
		name    string
		file    string // rỗng là không có tệp
		rows    []syncRow
		prune   bool
		shipped map[string]string
		want    []string
		refused string // chuỗi con của lỗi
	}{
		{name: "luật mới ghi nhận", file: syncFile("a", 1, ModeRecord, 10), want: []string{"add a 0>1 record"}},
		{name: "luật mới nháp giữ số của tệp", file: syncFile("a", 7, ModeDraft, 10), want: []string{"add a 0>7 draft"}},
		{name: "luật mới không được kêu ngay", file: syncFile("a", 1, ModeAlert, 10), refused: "a.yaml:5: mode: a new rule starts as draft or record"},
		{name: "luật mới tạm dừng", file: syncFile("a", 1, ModePaused, 10), refused: "a new rule starts as draft or record"},

		{
			name: "Git nhận, không đổi gì", file: syncFile("a", 1, ModeAlert, 10), rows: []syncRow{stored(3, ModeAlert, 10, false)},
			want: []string{"manage a 3>3 alert"},
		},
		{
			name: "Git nhận, nội dung khác", file: syncFile("a", 1, ModeAlert, 20), rows: []syncRow{stored(3, ModeAlert, 10, false)},
			want: []string{"manage a 3>4 alert"},
		},
		{
			name: "Git nhận, chế độ khác", file: syncFile("a", 1, ModeRecord, 10), rows: []syncRow{stored(3, ModeAlert, 10, false)},
			refused: "the running rule is in alert mode",
		},

		{name: "giống hệt", file: syncFile("a", 3, ModeAlert, 10), rows: []syncRow{stored(3, ModeAlert, 10, true)}},
		{name: "tệp ghi số cũ", file: syncFile("a", 1, ModeAlert, 10), rows: []syncRow{stored(3, ModeAlert, 10, true)}},
		{
			name: "xuống dòng Windows", file: strings.ReplaceAll(syncFile("a", 1, ModeAlert, 10), "\n", "\r\n"),
			rows: []syncRow{stored(3, ModeAlert, 10, true)},
		},
		{
			name: "nội dung khác", file: syncFile("a", 1, ModeAlert, 20), rows: []syncRow{stored(3, ModeAlert, 10, true)},
			want: []string{"update a 3>4 alert"},
		},
		{
			name: "tăng version để bật lại luật bị ngắt", file: syncFile("a", 9, ModeAlert, 10), rows: []syncRow{stored(3, ModeAlert, 10, true)},
			want: []string{"update a 3>9 alert"},
		},
		{
			name: "chỉ đổi chế độ", file: syncFile("a", 1, ModeAlert, 10), rows: []syncRow{stored(3, ModeRecord, 10, true)},
			want: []string{"mode a 3>4 alert"},
		},
		{
			name: "bật lại từ tạm dừng", file: syncFile("a", 1, ModeRecord, 10), rows: []syncRow{stored(3, ModePaused, 10, true)},
			want: []string{"mode a 3>4 record resumed"},
		},
		{
			name: "đổi cả hai", file: syncFile("a", 1, ModePaused, 20), rows: []syncRow{stored(3, ModeAlert, 10, true)},
			want: []string{"update a 3>4 paused"},
		},
		{
			name: "chuyển chế độ không có", file: syncFile("a", 1, ModeDraft, 10), rows: []syncRow{stored(3, ModeAlert, 10, true)},
			refused: "a rule in alert mode cannot go to draft",
		},

		{
			name: "sống lại", file: syncFile("a", 1, ModeRecord, 10), rows: []syncRow{gone(stored(3, ModeAlert, 10, true))},
			want: []string{"revive a 3>4 record resumed"},
		},
		{
			name: "sống lại không được kêu ngay", file: syncFile("a", 1, ModeAlert, 10), rows: []syncRow{gone(stored(3, ModeAlert, 10, true))},
			refused: "a new rule starts as draft or record",
		},

		{
			name: "đi kèm: đổi nội dung", file: syncFile("a", 1, ModeAlert, 20), rows: []syncRow{stored(1, ModeAlert, 10, true)},
			shipped: shipped, refused: `"a" ships with siem-go`,
		},
		{name: "đi kèm: luật mới sai nội dung", file: syncFile("a", 1, ModeRecord, 20), shipped: shipped, refused: "ships with siem-go"},
		{
			name: "đi kèm: đổi chế độ", file: syncFile("a", 1, ModePaused, 10), rows: []syncRow{stored(1, ModeAlert, 10, true)},
			shipped: shipped, want: []string{"mode a 1>2 paused"},
		},
		{
			name: "đi kèm: bằng bản đang chạy dù khác bản nhúng", file: syncFile("a", 1, ModeAlert, 30),
			rows: []syncRow{stored(2, ModeAlert, 30, false)}, shipped: shipped, want: []string{"manage a 2>2 alert"},
		},
		{
			name: "đi kèm: về lại bản nhúng", file: syncFile("a", 1, ModeAlert, 10), rows: []syncRow{stored(2, ModeAlert, 30, true)},
			shipped: shipped, want: []string{"update a 2>3 alert"},
		},

		{name: "mất tệp, không -prune", rows: []syncRow{stored(3, ModeAlert, 10, true)}, want: []string{"kept a"}},
		{name: "mất tệp, -prune", rows: []syncRow{stored(3, ModeAlert, 10, true)}, prune: true, want: []string{"remove a 3>3 alert"}},
		{
			name: "đi kèm mất tệp, -prune", rows: []syncRow{stored(3, ModeAlert, 10, true)}, prune: true, shipped: shipped,
			want: []string{"release a 3>3 alert"},
		},
		{name: "luật của web không bị đụng", rows: []syncRow{stored(3, ModeAlert, 10, false)}, prune: true},
		{name: "luật đã gỡ không gỡ nữa", rows: []syncRow{gone(stored(3, ModeAlert, 10, true))}, prune: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var files []Rule
			if tt.file != "" {
				files = append(files, parsedFile(t, tt.file))
			}
			plan, err := planSync(files, tt.rows, SyncOptions{Prune: tt.prune, Shipped: tt.shipped})
			if tt.refused != "" {
				var refused *RefusedError
				if !errors.As(err, &refused) || !strings.Contains(err.Error(), tt.refused) {
					t.Fatalf("planSync = %v, muốn từ chối có %q", err, tt.refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("planSync: %v", err)
			}
			if diff := cmp.Diff(tt.want, summary(plan)); diff != "" {
				t.Errorf("(-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestPlanSync_Source: phiên bản mới ghi đúng số vào dòng version của tệp và giữ mọi byte khác; không thêm phiên bản thì
// giữ nguyên bản đang lưu.
func TestPlanSync_Source(t *testing.T) {
	t.Parallel()
	file := syncFile("a", 1, ModeAlert, 20)
	plan, err := planSync([]Rule{parsedFile(t, file)}, []syncRow{stored(3, ModeAlert, 10, true)}, SyncOptions{})
	if err != nil || len(plan.Changes) != 1 {
		t.Fatalf("planSync = %+v, %v", plan, err)
	}
	c := plan.Changes[0]
	if want := strings.Replace(file, "version: 1 #", "version: 4 #", 1); c.Source != want {
		t.Errorf("Source =\n%s\nmuốn\n%s", c.Source, want)
	}
	if c.Previous != stored(3, ModeAlert, 10, true).Source || len(c.SHA256) != 64 {
		t.Errorf("Previous = %q, SHA256 = %q", c.Previous, c.SHA256)
	}
	old := stored(3, ModeAlert, 10, false)
	plan, err = planSync([]Rule{parsedFile(t, syncFile("a", 1, ModeAlert, 10))}, []syncRow{old}, SyncOptions{})
	if err != nil || len(plan.Changes) != 1 || plan.Changes[0].Source != old.Source {
		t.Errorf("Git nhận bản giống: Source = %+v, %v", plan.Changes, err)
	}
}

// TestPlanSync_Limit: trần số luật tính sau khi trừ luật bị gỡ, không tính luật đã gỡ.
func TestPlanSync_Limit(t *testing.T) {
	t.Parallel()
	rows := []syncRow{gone(syncRow{ID: "da-go", Version: 1, Mode: ModeRecord, Managed: true})}
	for i := range maxRules {
		id := "l" + strconv.Itoa(i)
		rows = append(rows, syncRow{ID: id, Version: 1, Mode: ModeRecord, Source: syncFile(id, 1, ModeRecord, 10)})
	}
	one := []Rule{parsedFile(t, syncFile("moi", 1, ModeRecord, 10))}
	if _, err := planSync(one, rows, SyncOptions{}); err == nil || !strings.Contains(err.Error(), "that would make 201 scheduled rules, the limit is 200") {
		t.Fatalf("planSync = %v, muốn từ chối vì trần", err)
	}
	rows[1].Managed = true
	if _, err := planSync(one, rows, SyncOptions{Prune: true}); err != nil {
		t.Errorf("gỡ một rồi thêm một phải được: %v", err)
	}
}
