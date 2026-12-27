package chmigrate

import (
	"errors"
	"io/fs"
	"maps"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/migrations"
)

func TestSplit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{name: "hai lệnh", in: "SELECT 1;\nSELECT 2;\n", want: []string{"SELECT 1", "SELECT 2"}},
		{name: "lệnh cuối không có chấm phẩy", in: "SELECT 1;\nSELECT 2", want: []string{"SELECT 1", "SELECT 2"}},
		{name: "chấm phẩy trong comment dòng", in: "-- a; b\nSELECT 1;", want: []string{"-- a; b\nSELECT 1"}},
		{name: "chỉ có comment thì bỏ", in: "SELECT 1;\n-- hết;\n", want: []string{"SELECT 1"}},
		{name: "chấm phẩy trong chuỗi", in: "SELECT 'a;b';", want: []string{"SELECT 'a;b'"}},
		{name: "nháy escape bằng gạch chéo", in: `SELECT 'it\'s;';SELECT 2`, want: []string{`SELECT 'it\'s;'`, "SELECT 2"}},
		{name: "nháy nhân đôi", in: "SELECT 'it''s;';SELECT 2", want: []string{"SELECT 'it''s;'", "SELECT 2"}},
		{name: "comment khối", in: "SELECT /* ; */ 1;", want: []string{"SELECT /* ; */ 1"}},
		{name: "định danh backtick", in: "SELECT 1 AS `a;b`;", want: []string{"SELECT 1 AS `a;b`"}},
		{name: "rỗng", in: "\n  \n", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tt.want, Split(tt.in)); diff != "" {
				t.Errorf("Split(%q) (-muốn +nhận):\n%s", tt.in, diff)
			}
		})
	}
}

func TestSubstitute(t *testing.T) {
	t.Parallel()
	got, err := substitute("CREATE TABLE ${db}.t; ALTER USER u BY '${u_sha256}'", map[string]string{"db": "siem", "u_sha256": "ab"})
	if err != nil {
		t.Fatalf("substitute: %v", err)
	}
	if want := "CREATE TABLE siem.t; ALTER USER u BY 'ab'"; got != want {
		t.Errorf("substitute() = %q, muốn %q", got, want)
	}
	_, err = substitute("${a_sha256} ${b_sha256} ${a_sha256}", map[string]string{})
	if !errors.Is(err, ErrMissingValue) {
		t.Fatalf("substitute thiếu giá trị = %v, muốn ErrMissingValue", err)
	}
	if !strings.Contains(err.Error(), "a_sha256, b_sha256") {
		t.Errorf("lỗi = %q, muốn liệt kê mỗi chỗ giữ thiếu một lần", err)
	}
}

// Mọi tệp thật trong migrations/clickhouse: đủ cặp up/down, mỗi lệnh chỉ dùng chỗ giữ đã biết,
// và DDL không viết cứng database siem (test integration chạy trên database ngẫu nhiên).
func TestRepoMigrationsWellFormed(t *testing.T) {
	t.Parallel()
	m := &Migrator{fsys: migrations.ClickHouse()}
	files, err := m.scan()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(files.versions) == 0 {
		t.Fatalf("không có tệp migration ClickHouse nào")
	}
	names := []string{accountsFile}
	for _, v := range files.versions {
		names = append(names, files.up[v], files.down[v])
	}
	vars := maps.Clone(searchLimits[install.Single])
	vars["db"] = "testdb"
	for _, a := range Accounts {
		vars[a+"_sha256"] = "00"
	}
	for _, name := range names {
		raw, err := fs.ReadFile(migrations.ClickHouse(), name)
		if err != nil {
			t.Fatalf("đọc %s: %v", name, err)
		}
		sql, err := substitute(string(raw), vars)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, stmt := range Split(sql) {
			if strings.Contains(stmt, " siem.") {
				t.Errorf("%s viết cứng database siem, muốn ${db}: %.60q", name, stmt)
			}
		}
	}
}

func TestScanRejectsUnpairedFile(t *testing.T) {
	t.Parallel()
	m := &Migrator{fsys: fstest.MapFS{"0001_a.up.sql": {Data: []byte("SELECT 1")}}}
	if _, err := m.scan(); err == nil {
		t.Errorf("scan() với tệp up không có down = nil, muốn lỗi")
	}
}
