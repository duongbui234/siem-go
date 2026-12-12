package pgmigrate

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/duongbui234/mini-siem/migrations"
)

// knownSchemas là danh sách schema của ADR-0010.
var knownSchemas = []string{"registry", "detection", "alertcase", "iam", "audit", "search", "content", "integration", "archive", "monitor", "fleet"}

var schemaRefRe = regexp.MustCompile(`\b(` + strings.Join(knownSchemas, "|") + `)\.[a-z_]+`)

// crossSchemaRefs trả các tham chiếu tới schema khác own trong một tệp migration; chỉ cho phép
// audit.audit_log ở dòng GRANT (ADR-0010 mục Xác nhận).
func crossSchemaRefs(own, sql string) []string {
	var bad []string
	for line := range strings.SplitSeq(sql, "\n") {
		code, _, _ := strings.Cut(line, "--")
		for _, m := range schemaRefRe.FindAllStringSubmatch(code, -1) {
			if m[1] == own {
				continue
			}
			if m[0] == "audit.audit_log" && strings.Contains(strings.ToUpper(code), "GRANT") {
				continue
			}
			bad = append(bad, m[0])
		}
	}
	return bad
}

// Quét migrations/postgres/<schema>/: tệp chỉ tham chiếu schema của chính thư mục (ADR-0010).
func TestMigrationsStayInOwnSchema(t *testing.T) {
	t.Parallel()
	fsys := migrations.Postgres()
	schemas, err := Schemas(fsys)
	if err != nil {
		t.Fatalf("Schemas: %v", err)
	}
	if !slices.Contains(schemas, "detection") || !slices.Contains(schemas, "alertcase") {
		t.Fatalf("Schemas() = %v, muốn có detection và alertcase (Phase 1)", schemas)
	}
	for _, s := range schemas {
		if !slices.Contains(knownSchemas, s) {
			t.Errorf("thư mục migrations/postgres/%s không phải schema của ADR-0010", s)
		}
		err := fs.WalkDir(fsys, s, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			raw, err := fs.ReadFile(fsys, path)
			if err != nil {
				return err
			}
			if bad := crossSchemaRefs(s, string(raw)); len(bad) > 0 {
				t.Errorf("%s tham chiếu schema khác: %v", path, bad)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("đọc %s: %v", s, err)
		}
	}
}

// Điểm hỏng của chính phép quét: tệp chạm schema khác phải bị bắt.
func TestCrossSchemaRefs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, own, sql string
		want           []string
	}{
		{name: "schema của mình", own: "detection", sql: "CREATE TABLE detection.schedule (id int);", want: nil},
		{name: "đọc schema khác", own: "detection", sql: "SELECT * FROM alertcase.alerts;", want: []string{"alertcase.alerts"}},
		{name: "ghi kiểm toán qua GRANT", own: "detection", sql: "GRANT INSERT ON audit.audit_log TO svc_detection;", want: nil},
		{name: "kiểm toán ngoài GRANT", own: "detection", sql: "INSERT INTO audit.audit_log VALUES (1);", want: []string{"audit.audit_log"}},
		{name: "trong comment", own: "detection", sql: "-- khác alertcase.alerts\nSELECT 1;", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := crossSchemaRefs(tt.own, tt.sql); !slices.Equal(got, tt.want) {
				t.Errorf("crossSchemaRefs(%q) = %v, muốn %v", tt.sql, got, tt.want)
			}
		})
	}
}

func TestUpRequiresEveryServicePassword(t *testing.T) {
	t.Parallel()
	_, err := Up(t.Context(), "postgres://unused", fstest.MapFS{}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "svc_detection, svc_alertcase") {
		t.Errorf("Up không mật khẩu = %v, muốn ErrMissingPassword liệt kê mọi role", err)
	}
}
