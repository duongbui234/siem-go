package contract_test

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/query"
)

// TestScope_ZeroSeesNothing giữ lời hứa quan trọng nhất của Scope: giá trị chưa ai điền không thấy gì. Cùng bảng đó
// kiểm luật "phải được xem tất cả nguồn góp vào" (ca nano số 16).
func TestScope_ZeroSeesNothing(t *testing.T) {
	var zero contract.Scope
	tests := []struct {
		name  string
		scope contract.Scope
		ids   []string
		want  bool
	}{
		{"zero, một nguồn", zero, []string{"bastion"}, false},
		{"zero, không nguồn nào", zero, nil, false},
		{"danh sách rỗng không phải là tất cả", contract.OnlySources(nil), []string{"bastion"}, false},
		{"đúng nguồn", contract.OnlySources([]string{"bastion"}), []string{"bastion"}, true},
		{"thiếu một trong hai", contract.OnlySources([]string{"bastion"}), []string{"bastion", "web"}, false},
		{"đủ cả hai", contract.OnlySources([]string{"web", "bastion"}), []string{"bastion", "web"}, true},
		{"đối tượng không ghi nguồn", contract.OnlySources([]string{"bastion"}), []string{}, false},
		{"tất cả", contract.AllSources(), []string{"bastion", "web"}, true},
		{"tất cả, không nguồn nào", contract.AllSources(), nil, true},
		{"tất cả, cả kiểm toán", contract.AllSources(), []string{"audit"}, true},
		{"tất cả trừ kiểm toán, nguồn khác", contract.AllSources().WithoutAudit(), []string{"bastion"}, true},
		{"tất cả trừ kiểm toán, không nguồn nào", contract.AllSources().WithoutAudit(), nil, true},
		{"tất cả trừ kiểm toán, chỉ kiểm toán", contract.AllSources().WithoutAudit(), []string{"audit"}, false},
		{"tất cả trừ kiểm toán, có góp từ kiểm toán", contract.AllSources().WithoutAudit(), []string{"bastion", "audit"}, false},
		{"theo tên trừ kiểm toán", contract.OnlySources([]string{"bastion", "audit"}).WithoutAudit(), []string{"audit"}, false},
		{"theo tên trừ kiểm toán, nguồn còn lại", contract.OnlySources([]string{"bastion", "audit"}).WithoutAudit(), []string{"bastion"}, true},
		{"zero trừ kiểm toán vẫn không thấy gì", zero.WithoutAudit(), []string{"bastion"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.scope.Covers(tt.ids); got != tt.want {
				t.Errorf("Covers(%q) = %v, muốn %v", tt.ids, got, tt.want)
			}
		})
	}
	if got := contract.AllSources().WithoutAudit(); !got.All() || len(got.Except()) != 1 || got.Except()[0] != contract.AuditSource {
		t.Errorf("mọi nguồn trừ kiểm toán: All = %v, Except = %q; muốn true và [audit]", got.All(), got.Except())
	}
	if zero.Except() == nil || contract.AllSources().Except() == nil || len(contract.AllSources().Except()) != 0 {
		t.Error("Except phải là slice rỗng khác nil khi không loại gì: nil vào SQL thành NULL")
	}
	if zero.All() || zero.Sources() == nil || len(zero.Sources()) != 0 {
		t.Errorf("Scope zero: All = %v, Sources = %#v; muốn false và slice rỗng khác nil", zero.All(), zero.Sources())
	}
}

// TestOnlySources_Copies kiểm rằng sửa slice đã đưa vào, hay slice lấy ra, không đổi được điều Scope cho xem.
func TestOnlySources_Copies(t *testing.T) {
	ids := []string{"bastion"}
	s := contract.OnlySources(ids)
	ids[0] = "web"
	s.Sources()[0] = "web"
	if !s.Covers([]string{"bastion"}) || s.Covers([]string{"web"}) {
		t.Errorf("Scope đổi theo slice bên ngoài: %q", s.Sources())
	}
}

// TestScope_AuditSourceMatchesQuery: tên nguồn của nhật ký kiểm toán được viết ở hai gói không import nhau được. Lệch thì
// quyền chặn một tên mà bộ lọc của luật và của câu tìm chặn tên khác, nên người thiếu audit.read đọc được nhật ký (T-68).
func TestScope_AuditSourceMatchesQuery(t *testing.T) {
	if contract.AuditSource != query.AuditSource {
		t.Errorf("contract.AuditSource = %q, query.AuditSource = %q", contract.AuditSource, query.AuditSource)
	}
}
