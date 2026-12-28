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
		{"admin lấy từ mã", RoleAdmin, nil, true, []Permission{AlertsRead, AlertsTriage, EventsSearch, AuditRead, SearchesCancelAny, RulesRead, RulesDraft, RulesPublish, ExceptionsWrite, SourcesRead, SourcesWrite, HealthRead, APIKeysOwn, UsersWrite, NotifyWrite}},
		{"analyst không đọc kiểm toán, không bật luật", RoleAnalyst, nil, true, []Permission{AlertsRead, AlertsTriage, EventsSearch, RulesRead, RulesDraft, ExceptionsWrite, SourcesRead, HealthRead, APIKeysOwn}},
		{"viewer lấy từ mã, bỏ qua bảng", RoleViewer, []string{"alerts.triage"}, true, []Permission{AlertsRead, EventsSearch, HealthRead}},
		{"tự tạo lấy từ bảng", "truc", []string{"alerts.read"}, false, []Permission{AlertsRead}},
		{"quyền lạ bị bỏ qua", "truc", []string{"users.delete", "alerts.triage", "*"}, false, []Permission{AlertsTriage}},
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
		"tự tạo":              newRole("truc", []string{"rules.publish", "rules.draft", "exceptions.write", "sources.write", "notify.write"}, []string{"bastion"}, false),
		"không nguồn nào":     newRole("truc", []string{"rules.publish", "rules.draft", "exceptions.write"}, []string{}, false),
	} {
		if r.Allows(RulesPublish) || r.Allows(ExceptionsWrite) || r.Allows(SourcesWrite) || r.Allows(NotifyWrite) || !r.Allows(RulesDraft) {
			t.Errorf("%s: quyền = %q, muốn có rules.draft mà không có quyền tác động mọi nguồn", name, r.Permissions())
		}
	}
	if r := newRole("truc", []string{"rules.publish"}, nil, false); !r.Allows(RulesPublish) {
		t.Errorf("vai trò mọi nguồn mất rules.publish: %q", r.Permissions())
	}
}

// TestRole_AuditReadNeedsAuditSource_T56: nhật ký kiểm toán nêu tên mọi nguồn, câu tìm của người khác và điều kiện
// ngoại lệ. Nên audit.read chỉ có tác dụng khi vai trò xem được nguồn "audit", đúng điều kiện ô tìm đang đặt cho nguồn
// đó: không thì người chỉ xem vài nguồn đọc ở trang /audit đúng thứ họ không tìm được.
func TestRole_AuditReadNeedsAuditSource_T56(t *testing.T) {
	for name, tt := range map[string]struct {
		sources []string
		want    bool
	}{
		"mọi nguồn":              {nil, true},
		"vài nguồn, có audit":    {[]string{"bastion", "audit"}, true},
		"vài nguồn, không audit": {[]string{"bastion"}, false},
		"không nguồn nào":        {[]string{}, false},
	} {
		custom := newRole("kiem", []string{"audit.read", "alerts.read"}, tt.sources, false)
		for who, r := range map[string]Role{"tự tạo": custom, "admin": newRole(RoleAdmin, nil, tt.sources, true)} {
			if r.Allows(AuditRead) != tt.want || !r.Allows(AlertsRead) {
				t.Errorf("%s, %s: quyền = %q, muốn audit.read = %t", name, who, r.Permissions(), tt.want)
			}
		}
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

// TestPrincipal_CanGrant_T51: cho được một vai trò chỉ khi mọi quyền và mọi nguồn của nó là thứ người cho đang có, và
// vai trò admin chỉ admin đụng được, kể cả khi người cho có đủ quyền và mọi nguồn.
func TestPrincipal_CanGrant_T51(t *testing.T) {
	admin := UserPrincipal(User{Login: "a"}, newRole(RoleAdmin, nil, nil, true))
	helper := UserPrincipal(User{Login: "h"}, newRole("helpdesk", []string{"users.write", "alerts.read"}, []string{"web"}, false))
	wide := UserPrincipal(User{Login: "w"}, newRole("rong", []string{"users.write", "alerts.read", "alerts.triage", "events.search"}, nil, false))
	// Vai trò tự tạo mang đúng mọi quyền của admin, mọi nguồn. Lệnh của bản này không tạo ra được nó (vai trò mới chỉ
	// giống viewer hay analyst), nhưng bảng ghi được, và khi đó chỉ còn luật "chỉ admin giao admin" đứng chặn.
	all := make([]string, len(permissions))
	for i, p := range permissions {
		all[i] = string(p)
	}
	full := UserPrincipal(User{Login: "f"}, newRole("phong-quan-tri", all, nil, false))
	for name, tt := range map[string]struct {
		by   Principal
		role Role
		want bool
	}{
		"mọi quyền mà không phải admin":         {full, newRole(RoleAdmin, nil, nil, true), false},
		"mọi quyền cho được vai trò khác":       {full, newRole(RoleAnalyst, nil, nil, true), true},
		"admin cho admin":                       {admin, newRole(RoleAdmin, nil, nil, true), true},
		"admin cho analyst":                     {admin, newRole(RoleAnalyst, nil, nil, true), true},
		"đủ quyền vẫn không đụng được admin":    {wide, newRole(RoleAdmin, nil, nil, true), false},
		"thiếu một quyền":                       {helper, newRole("xem", []string{"events.search"}, []string{"web"}, false), false},
		"đúng quyền, đúng nguồn":                {helper, newRole("xem", []string{"alerts.read"}, []string{"web"}, false), true},
		"nguồn khác":                            {helper, newRole("xem", []string{"alerts.read"}, []string{"bastion"}, false), false},
		"mọi nguồn khi mình chỉ có một":         {helper, newRole("xem", []string{"alerts.read"}, nil, false), false},
		"không nguồn nào":                       {helper, newRole("xem", []string{"alerts.read"}, []string{}, false), true},
		"người mọi nguồn cho vai trò một nguồn": {wide, newRole("xem", []string{"alerts.read"}, []string{"web"}, false), true},
		"người chưa đổi mật khẩu đầu":           {UserPrincipal(User{Login: "a", MustChangePassword: true}, newRole(RoleAdmin, nil, nil, true)), newRole("xem", []string{"alerts.read"}, nil, false), false},
	} {
		if got := tt.by.CanGrant(tt.role); got != tt.want {
			t.Errorf("%s: CanGrant = %v, muốn %v", name, got, tt.want)
		}
	}
}
