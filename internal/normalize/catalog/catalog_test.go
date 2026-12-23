package catalog_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/normalize/catalog"
)

// Seam: catalog.Parse, chỗ Normalizer kiểm tệp nguồn trước khi nhận việc (quy-tac-code
// mục 6): tệp sai thì target không khởi động, với lỗi nêu đủ chỗ sai.
func TestParse_RejectsInvalidRegistry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, yaml string
		wantErrs   []string
	}{
		{name: "YAML hỏng", yaml: "sources: [", wantErrs: []string{"decode yaml"}},
		{name: "khoá gốc lạ", yaml: "groups: []\n", wantErrs: []string{"field groups not found"}},
		{name: "lớp sai, nguồn trỏ lớp lạ, quên lớp, trùng tên", yaml: `
storage_classes:
  - {storage_class: 0, name: a, retention_days: 0}
  - {storage_class: 1, name: b, retention_days: 7}
sources:
  - {source_id: web-01, storage_class: 5}
  - {source_id: web-02}
  - {source_id: web-03, storage_class: 1}
  - {source_id: web-03, storage_class: 1}
`, wantErrs: []string{`storage class "a": retention_days`, "source web-01: unknown storage_class 5", "source web-02: storage_class missing", "source web-03: duplicate"}},
		// 36500 ngày đẩy mốc hết hạn qua năm 2105, giới hạn của cột expires_at: mọi sự kiện của
		// nguồn sẽ vào topic lỗi.
		{name: "số ngày giữ quá lớn", yaml: `
storage_classes: [{storage_class: 0, name: a, retention_days: 36500}]
sources: [{source_id: web-01, storage_class: 0, parser: sshd}]
`, wantErrs: []string{`storage class "a": retention_days must be at most 10000`}},
		{name: "múi giờ không tồn tại", yaml: `
storage_classes: [{storage_class: 1, name: b, retention_days: 2}]
sources: [{source_id: web-01, storage_class: 1, parser: sshd, timezone: Mars/Olympus}]
`, wantErrs: []string{"Mars/Olympus"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := catalog.Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("Parse = nil, muốn lỗi")
			}
			for _, w := range tc.wantErrs {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Parse lỗi = %v, muốn có %q", err, w)
				}
			}
		})
	}
}

// Nguồn không khai múi giờ thì dùng UTC, và mỗi nguồn mang lớp thời hạn của chính nó.
func TestParse_LookupDefaultsTimezoneToUTC(t *testing.T) {
	t.Parallel()
	c, err := catalog.Parse([]byte(`
storage_classes: [{storage_class: 3, name: c, retention_days: 9}]
sources: [{source_id: web-01, storage_class: 3, parser: sshd}]
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	src, pol, ok := c.Lookup("web-01")
	if !ok || src.Parser != "sshd" || src.Location.String() != "UTC" || pol.StorageClass != 3 || pol.RetentionDays != 9 {
		t.Errorf("Lookup = %+v, %+v, %v; muốn sshd UTC, lớp 3 giữ 9 ngày", src, pol, ok)
	}
	if _, _, ok := c.Lookup("db-01"); ok {
		t.Errorf("Lookup(db-01) = true, muốn false: nguồn không khai")
	}
}
