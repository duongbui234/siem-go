package auth

import (
	"slices"
	"testing"
)

// TestRole_Permissions kiểm rằng quyền của vai trò dựng sẵn lấy từ mã chứ không từ bảng, quyền lạ trong bảng bị bỏ
// qua, và mọi trường hợp không chắc đều ra không quyền.
func TestRole_Permissions(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		stored  []string
		builtin bool
		want    []Permission
	}{
		{"admin lấy từ mã", RoleAdmin, nil, true, []Permission{AlertsRead, AlertsTriage, EventsSearch, AuditRead, SearchesCancelAny}},
		{"analyst không đọc kiểm toán", RoleAnalyst, nil, true, []Permission{AlertsRead, AlertsTriage, EventsSearch}},
		{"viewer lấy từ mã, bỏ qua bảng", RoleViewer, []string{"alerts.triage"}, true, []Permission{AlertsRead, EventsSearch}},
		{"tự tạo lấy từ bảng", "truc", []string{"alerts.read"}, false, []Permission{AlertsRead}},
		{"quyền lạ bị bỏ qua", "truc", []string{"users.write", "alerts.triage", "*"}, false, []Permission{AlertsTriage}},
		{"dựng sẵn mà bản này không biết", "auditor", []string{"alerts.read"}, true, nil},
		{"admin bị sửa thành tự tạo", RoleAdmin, nil, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRole(tt.id, tt.stored, nil, tt.builtin)
			if got := r.Permissions(); !slices.Equal(got, tt.want) {
				t.Errorf("Permissions = %q, muốn %q", got, tt.want)
			}
		})
	}
}

// TestRole_ScopeAndZero kiểm cách đọc cột source_ids (NULL là mọi nguồn, mảng rỗng là không nguồn nào) và giá trị
// zero của Role.
func TestRole_ScopeAndZero(t *testing.T) {
	var zero Role
	if zero.Allows(AlertsRead) || zero.Scope.All() || zero.Scope.Covers([]string{"bastion"}) {
		t.Errorf("Role zero có quyền hay thấy nguồn: %+v", zero)
	}
	if !newRole("truc", nil, nil, false).Scope.All() {
		t.Error("source_ids NULL phải là mọi nguồn")
	}
	if s := newRole("truc", nil, []string{}, false).Scope; s.All() || s.Covers([]string{"bastion"}) {
		t.Errorf("source_ids rỗng phải là không nguồn nào: %+v", s)
	}
}
