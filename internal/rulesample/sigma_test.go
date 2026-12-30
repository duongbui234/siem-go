package rulesample_test

import (
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// TestSigma_CatalogRulesParse: mọi luật đã dịch của kho đi kèm qua được đúng phép đọc tệp luật mà lúc người dùng thêm nó
// sẽ chạy, và ra đúng những gì ADR-0058 đòi: chế độ nháp, tức thời, DRL-1.1, giữ tác giả và liên kết. Test nằm ở gói
// này vì nó biết cả detect lẫn sigma, hai gói không biết nhau.
func TestSigma_CatalogRulesParse(t *testing.T) {
	t.Parallel()
	sources, err := sigma.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := sigma.Load(content.Sigma, sources)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range catalog.Entries() {
		if e.Skip != nil {
			continue
		}
		checked++
		r, err := detect.Parse(e.Path, e.Rule.YAML)
		if err != nil {
			t.Errorf("%v", err)
			continue
		}
		if r.ID != e.Rule.ID || r.Mode != detect.ModeDraft || !r.Realtime || r.License != "DRL-1.1" ||
			r.Author != e.Rule.Author || r.Reference != e.Rule.Reference || r.Query != e.Rule.Query {
			t.Errorf("%s: parsed rule differs: %s %s realtime=%v %s %q %q", e.Path, r.ID, r.Mode, r.Realtime, r.License, r.Author, r.Reference)
		}
	}
	if checked < 2000 {
		t.Errorf("checked %d rules, the catalog no longer loads", checked)
	}
}
