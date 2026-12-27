package contract_test

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/contract"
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.scope.Covers(tt.ids); got != tt.want {
				t.Errorf("Covers(%q) = %v, muốn %v", tt.ids, got, tt.want)
			}
		})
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
