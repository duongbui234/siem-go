package catalog_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/mini-siem/internal/normalize/catalog"
	"github.com/duongbui234/mini-siem/internal/tenant/tenanttest"
)

// Seam: catalog.Parse, chỗ Normalizer kiểm tệp Registry trước khi nhận việc (quy-tac-code
// mục 6): tệp sai thì target không khởi động, với lỗi nêu đủ chỗ sai.
func TestParse_RejectsInvalidRegistry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, yaml string
		wantErrs   []string
	}{
		{name: "YAML hỏng", yaml: "tenants: [", wantErrs: []string{"decode yaml"}},
		{name: "gói hot_days lớn hơn retention_days, tenant trỏ gói lạ, múi giờ sai", yaml: `
storage_classes:
  - {storage_class: 0, name: a, hot_days: 40, retention_days: 30}
tenants:
  - tenant_id: acme
    storage_class: 5
  - tenant_id: globex
    storage_class: 0
  - tenant_id: Bad_Tenant
    storage_class: 0
`, wantErrs: []string{`storage class "a"`, "tenant acme: unknown storage_class 5", "tenant globex: unknown storage_class 0", "Bad_Tenant"}},
		{name: "múi giờ không tồn tại", yaml: `
storage_classes: [{storage_class: 1, name: b, hot_days: 1, retention_days: 2}]
tenants:
  - tenant_id: acme
    storage_class: 1
    sources: [{source_id: web01, parser: sshd, timezone: Mars/Olympus}]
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

func TestParse_LookupDefaultsTimezoneToUTC(t *testing.T) {
	t.Parallel()
	c, err := catalog.Parse([]byte(`
storage_classes: [{storage_class: 3, name: c, hot_days: 2, retention_days: 9}]
tenants:
  - tenant_id: acme
    storage_class: 3
    sources: [{source_id: web01, parser: sshd}]
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	src, pol, ok := c.Lookup(tenanttest.New(t, "acme"), "web01")
	if !ok || src.Parser != "sshd" || src.Location.String() != "UTC" || pol.StorageClass != 3 || pol.RetentionDays != 9 {
		t.Errorf("Lookup = %+v, %+v, %v; muốn sshd UTC, gói 3 giữ 9 ngày", src, pol, ok)
	}
	if _, _, ok := c.Lookup(tenanttest.New(t, "globex"), "web01"); ok {
		t.Errorf("Lookup(globex, web01) = true, muốn false: nguồn thuộc tenant khác")
	}
}
