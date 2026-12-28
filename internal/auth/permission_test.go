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
		{"admin lấy từ mã", RoleAdmin, nil, true, []Permission{AlertsRead, AlertsTriage, EventsSearch, AuditRead, SearchesCancelAny, RulesRead, RulesDraft, RulesPublish, ExceptionsWrite, SourcesRead, SourcesWrite, HealthRead}},
		{"analyst không đọc kiểm toán, không bật luật", RoleAnalyst, nil, true, []Permission{AlertsRead, AlertsTriage, EventsSearch, RulesRead, RulesDraft, ExceptionsWrite, SourcesRead, HealthRead}},
		{"viewer lấy từ mã, bỏ qua bảng", RoleViewer, []string{"alerts.triage"}, true, []Permission{AlertsRead, EventsSearch, HealthRead}},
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

// TestRole_PublishNeedsAllSources_T56: quyền đổi thứ tác động lên mọi nguồn không có tác dụng khi vai trò chỉ xem vài
// nguồn, dù là vai trò dựng sẵn hay tự tạo; các quyền khác giữ nguyên.
func TestRole_PublishNeedsAllSources_T56(t *testing.T) {
	for name, r := range map[string]Role{
		"admin bị giới hạn":   newRole(RoleAdmin, nil, []string{"bastion"}, true),
		"analyst bị giới hạn": newRole(RoleAnalyst, nil, []string{"bastion"}, true),
		"tự tạo":              newRole("truc", []string{"rules.publish", "rules.draft", "exceptions.write", "sources.write"}, []string{"bastion"}, false),
		"không nguồn nào":     newRole("truc", []string{"rules.publish", "rules.draft", "exceptions.write"}, []string{}, false),
	} {
		if r.Allows(RulesPublish) || r.Allows(ExceptionsWrite) || r.Allows(SourcesWrite) || !r.Allows(RulesDraft) {
			t.Errorf("%s: quyền = %q, muốn có rules.draft mà không có quyền tác động mọi nguồn", name, r.Permissions())
		}
	}
	if r := newRole("truc", []string{"rules.publish"}, nil, false); !r.Allows(RulesPublish) {
		t.Errorf("vai trò mọi nguồn mất rules.publish: %q", r.Permissions())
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
