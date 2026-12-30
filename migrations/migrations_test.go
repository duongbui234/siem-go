package migrations

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// destructive là những câu lệnh làm bản siem-go cũ không còn chạy được trên lược đồ mới.
var destructive = regexp.MustCompile(`(?i)\bDROP\s+TABLE\b|\bDROP\s+COLUMN\b|\bRENAME\b|` +
	`\bALTER\s+(COLUMN\s+)?\S+\s+(SET\s+DATA\s+)?TYPE\b|\bMODIFY\s+COLUMN\b`)

// lineComment là chú thích một dòng của SQL, bỏ trước khi tìm để lời giải thích không bị coi là câu lệnh.
var lineComment = regexp.MustCompile(`--[^\n]*`)

// upStatements trả phần lệnh chạy khi nâng cấp của một tệp migration: phần Up của tệp goose, hay cả tệp .up.sql của
// ClickHouse, đã bỏ chú thích.
func upStatements(sql string) string {
	up, _, _ := strings.Cut(sql, "-- +goose Down")
	return lineComment.ReplaceAllString(up, "")
}

// TestMigrations_UpOnlyAdds: `siemctl upgrade` tạo bảng bằng bản mới trong khi bản cũ còn chạy, và quay lui về bản cũ
// trên lược đồ mới (LLD 13 mục 3.8). Nên migration mới chỉ được thêm. Tệp đã phát hành trước luật này được miễn; danh
// sách đó không nhận thêm tên mới.
func TestMigrations_UpOnlyAdds(t *testing.T) {
	t.Parallel()
	exempt := []string{"postgres/siem/00004_canh_bao_luat.sql"}
	checked := 0
	err := fs.WalkDir(files, ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		// postgres/bootstrap.sql và clickhouse/accounts.sql không phải migration.
		migration := strings.HasPrefix(path, "clickhouse/") && strings.HasSuffix(path, ".up.sql") ||
			strings.HasPrefix(path, "postgres/") && strings.Count(path, "/") == 2
		if !migration || slices.Contains(exempt, path) {
			return nil
		}
		checked++
		data, err := files.ReadFile(path)
		if err != nil {
			return err
		}
		if found := destructive.FindString(upStatements(string(data))); found != "" {
			t.Errorf("%s: %q trong phần Up; bản cũ sẽ hỏng khi quay lui. Thêm cột hay bảng mới thay vì sửa cái đang dùng", path, found)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Errorf("chỉ kiểm được %d tệp: bài đã trượt khỏi thư mục migration", checked)
	}
}

// TestMigrations_UpOnlyAdds_Pattern: mẫu thật sự bắt được những câu lệnh nó phải bắt, và không bắt câu chỉ thêm.
func TestMigrations_UpOnlyAdds_Pattern(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		sql string
		bad bool
	}{
		{"-- +goose Up\nDROP TABLE siem.a;", true},
		{"-- +goose Up\nalter table siem.a drop column b;", true},
		{"-- +goose Up\nALTER TABLE siem.a RENAME TO b;", true},
		{"-- +goose Up\nALTER TABLE siem.a ALTER COLUMN b TYPE bigint;", true},
		{"-- +goose Up\nALTER TABLE siem.a ALTER b SET DATA TYPE bigint;", true},
		{"ALTER TABLE siem.events MODIFY COLUMN a String", true},
		{"-- +goose Up\nALTER TABLE siem.a ADD COLUMN b text;", false},
		{"-- +goose Up\n-- không DROP TABLE ở đây\nCREATE TABLE siem.b (type text);", false},
		{"-- +goose Up\nSELECT 1;\n-- +goose Down\nDROP TABLE siem.b;", false},
		{"-- +goose Up\nALTER TABLE siem.a ALTER COLUMN b SET DEFAULT 1;", false},
	} {
		if got := destructive.MatchString(upStatements(tt.sql)); got != tt.bad {
			t.Errorf("%q: bắt = %v, muốn %v", tt.sql, got, tt.bad)
		}
	}
}
