package install_test

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
)

// TestIdentityVerify: lệch mã hay kiểu cài thì lỗi nêu cả hai giá trị; lệch cả hai thì báo cả hai
// trong một lần.
func TestIdentityVerify(t *testing.T) {
	t.Parallel()
	a, b := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"), uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	stored := install.Identity{ID: a, Profile: install.Lab}
	tests := []struct {
		name string
		cfg  install.Identity
		want []string // các đoạn lỗi phải nêu; rỗng là không lỗi
	}{
		{name: "khớp", cfg: stored},
		{name: "mã khác", cfg: install.Identity{ID: b, Profile: install.Lab}, want: []string{a.String(), b.String()}},
		{name: "kiểu cài khác", cfg: install.Identity{ID: a, Profile: install.Cluster}, want: []string{`"cluster"`, `"lab"`}},
		{
			name: "cả hai khác", cfg: install.Identity{ID: b, Profile: install.Single},
			want: []string{a.String(), b.String(), `"single"`, `"lab"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Verify(stored)
			if len(tt.want) == 0 {
				if err != nil {
					t.Errorf("Verify = %v, muốn nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Verify = nil, muốn lỗi")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Verify = %q, muốn nêu %s", err, w)
				}
			}
		})
	}
}

// TestProfileValid: chỉ ba kiểu cài của ADR-0030, không phân biệt được thì không chạy.
func TestProfileValid(t *testing.T) {
	t.Parallel()
	for p, want := range map[install.Profile]bool{
		install.Single: true, install.Lab: true, install.Cluster: true, "": false, "prod": false, "Lab": false,
	} {
		if got := p.Valid(); got != want {
			t.Errorf("Profile(%q).Valid() = %v, muốn %v", p, got, want)
		}
	}
}
