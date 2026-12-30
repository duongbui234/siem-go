package coverage_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/coverage"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

const sysmon = "Microsoft-Windows-Sysmon/Operational"

// rule dựng một luật đang chạy từ câu truy vấn của nó.
func rule(t *testing.T, id, src string, technique, requires []string) coverage.Rule {
	t.Helper()
	p, err := query.Compile(src)
	if err != nil {
		t.Fatalf("Compile(%q): %v", src, err)
	}
	return coverage.Rule{ID: id, Name: id, Technique: technique, Requires: requires, Plan: p}
}

// table là một bảng ATT&CK nhỏ cho phép tính: hai kỹ thuật cha, một kỹ thuật con.
func table() *coverage.Attack {
	return &coverage.Attack{Techniques: []coverage.Technique{
		{ID: "T1059", Name: "Command and Scripting Interpreter"},
		{ID: "T1059.001", Name: "PowerShell"},
		{ID: "T1105", Name: "Ingress Tool Transfer"},
		{ID: "T1110", Name: "Brute Force"},
	}}
}

// states rút trạng thái từng kỹ thuật của lưới.
func states(g coverage.Grid) map[string]coverage.State {
	out := map[string]coverage.State{}
	for _, t := range g.Techniques {
		out[t.ID] = t.State
	}
	return out
}

// TestCompute kiểm ba trạng thái: có phủ khi một luật thoả được trên một nhóm; thiếu trường khai, trường bộ lọc đòi hay
// kênh Windows thì "có luật, không có dữ liệu"; luật của kỹ thuật con tính cả cho cha.
func TestCompute(t *testing.T) {
	t.Parallel()
	seen := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	ps := coverage.Group{
		SourceID: "win", Parser: "windows", Class: 1007, Channel: sysmon, LastSeen: seen,
		Fields: []string{"process.cmd_line", "unmapped.Channel", "unmapped.EventID"},
	}
	ssh := coverage.Group{
		SourceID: "bastion", Parser: "sshd", Class: 3002, LastSeen: seen.Add(-time.Hour),
		Fields: []string{"user.name", "src_endpoint.ip"},
	}
	tests := []struct {
		name  string
		rules []coverage.Rule
		want  map[string]coverage.State
	}{
		{"không luật nào", nil, map[string]coverage.State{"T1059": "none", "T1059.001": "none", "T1105": "none", "T1110": "none"}},
		{"trường bộ lọc đòi chưa tới", []coverage.Rule{
			rule(t, "certutil", `class_uid=1007 unmapped.OriginalFileName="certutil.exe"`, []string{"T1105"}, nil),
		}, map[string]coverage.State{"T1059": "none", "T1059.001": "none", "T1105": "no_data", "T1110": "none"}},
		{"trường luật khai cần chưa tới", []coverage.Rule{
			rule(t, "cmd", `class_uid=1007 process.cmd_line CONTAINS urlcache`, []string{"T1105"}, []string{"user.name"}),
		}, map[string]coverage.State{"T1059": "none", "T1059.001": "none", "T1105": "no_data", "T1110": "none"}},
		{"trường sự kiện nào cũng mang không cần thấy", []coverage.Rule{
			rule(t, "cmd", `process.cmd_line CONTAINS urlcache`, []string{"T1105"}, []string{"source_id", "class_uid", "parser"}),
		}, map[string]coverage.State{"T1059": "none", "T1059.001": "none", "T1105": "covered", "T1110": "none"}},
		{"kênh có dữ liệu, kỹ thuật con tính cho cha", []coverage.Rule{
			rule(t, "ps", `unmapped.Channel="microsoft-windows-sysmon/operational" unmapped.EventID=1`, []string{"T1059.001"}, nil),
		}, map[string]coverage.State{"T1059": "covered", "T1059.001": "covered", "T1105": "none", "T1110": "none"}},
		{"kênh chưa thu thì trường cùng tên của kênh khác không tính", []coverage.Rule{
			rule(t, "ps4104", `unmapped.Channel="Microsoft-Windows-PowerShell/Operational" unmapped.EventID=4104`, []string{"T1059.001"}, nil),
		}, map[string]coverage.State{"T1059": "no_data", "T1059.001": "no_data", "T1105": "none", "T1110": "none"}},
		{"một luật có dữ liệu là đủ", []coverage.Rule{
			rule(t, "rdp", `class_uid=3002 unmapped.LogonType=10`, []string{"T1110"}, nil),
			rule(t, "ssh", `class_uid=3002 status_id=2`, []string{"T1110"}, []string{"user.name"}),
		}, map[string]coverage.State{"T1059": "none", "T1059.001": "none", "T1105": "none", "T1110": "covered"}},
		{"luật lọc theo nguồn không gửi trường đó", []coverage.Rule{
			rule(t, "vpn", `source_id=vpn class_uid=3002`, []string{"T1110"}, nil),
		}, map[string]coverage.State{"T1059": "none", "T1059.001": "none", "T1105": "none", "T1110": "no_data"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := coverage.Compute(table(), tt.rules, []coverage.Group{ps, ssh})
			if diff := cmp.Diff(tt.want, states(got)); diff != "" {
				t.Errorf("trạng thái (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestCompute_Channels: kênh mà luật đang chạy đọc hiện kèm số luật và lần cuối thấy; mỗi luật đếm một lần, tên so không
// phân biệt hoa thường; kênh không thấy thì giờ để trống. Kỹ thuật lạ được nêu riêng.
func TestCompute_Channels(t *testing.T) {
	t.Parallel()
	seen := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	rules := []coverage.Rule{
		rule(t, "a", `unmapped.Channel=Security unmapped.EventID=4625`, []string{"T1110"}, nil),
		rule(t, "b", `unmapped.Channel=security OR unmapped.Channel=System`, []string{"T9999"}, nil),
		rule(t, "c", `unmapped.Channel IN (System, "Windows PowerShell")`, nil, nil),
	}
	groups := []coverage.Group{
		{SourceID: "win", Parser: "windows", Class: 3002, Channel: "Security", LastSeen: seen, Fields: []string{"unmapped.Channel"}},
		{SourceID: "win2", Parser: "windows", Class: 0, Channel: "Security", LastSeen: seen.Add(-time.Hour), Fields: []string{"unmapped.Channel"}},
	}
	got := coverage.Compute(table(), rules, groups)
	want := []coverage.ChannelState{{Name: "Security", Rules: 2, LastSeen: seen}, {Name: "System", Rules: 2}, {Name: "Windows PowerShell", Rules: 1}}
	if diff := cmp.Diff(want, got.Channels); diff != "" {
		t.Errorf("kênh (-muốn +được):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"T9999"}, got.Unknown); diff != "" {
		t.Errorf("kỹ thuật lạ (-muốn +được):\n%s", diff)
	}
}

// TestAttack_Notice: bảng đi kèm đọc được, và mang đúng giấy phép cùng dòng bản quyền mà MITRE đòi mọi bản sao phải có
// (ADR-0032).
func TestAttack_Notice(t *testing.T) {
	t.Parallel()
	a, err := coverage.LoadAttack(content.Attack)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.Copyright, "The MITRE Corporation") || !strings.Contains(a.License, a.Copyright) {
		t.Errorf("giấy phép không chép dòng bản quyền %q", a.Copyright)
	}
	if !strings.Contains(a.License, "non-exclusive, royalty-free license") {
		t.Error("giấy phép không phải giấy phép của ATT&CK")
	}
}

// TestAttack_CoversShippedRules: mọi kỹ thuật mà luật đi kèm nêu có trong bảng, để trang không lặng lẽ bỏ một luật khi
// ghim bản ATT&CK cũ hơn luật.
func TestAttack_CoversShippedRules(t *testing.T) {
	t.Parallel()
	a, err := coverage.LoadAttack(content.Attack)
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, technique := range a.Techniques {
		known[technique.ID] = true
	}
	shipped, err := detect.Shipped(content.Rules, "rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(shipped) == 0 {
		t.Fatal("không đọc được luật đi kèm nào")
	}
	for name, source := range shipped {
		r, err := detect.Parse(name+".yaml", []byte(source))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, id := range r.Technique {
			if !known[id] {
				t.Errorf("luật %s nêu %s, không có trong bảng ATT&CK %s", r.ID, id, a.Version)
			}
		}
	}
}
