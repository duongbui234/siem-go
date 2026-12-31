package siemctl

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
)

// TestResolveInstall đi hết từng dòng của bảng LLD 02 mục 3.3: ba chỗ giữ mã (cấu hình,
// PostgreSQL, kho) đang nói gì thì migrate ghi gì, hay từ chối.
func TestResolveInstall(t *testing.T) {
	t.Parallel()
	a := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	b := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	fresh := uuid.MustParse("11111111-2222-4333-8444-555555555555")
	tests := []struct {
		name                    string
		config, postgres, store uuid.UUID
		storedProfile           install.Profile // kiểu cài PostgreSQL đang giữ; trống thì là lab
		newStore                bool
		want                    installPlan
		wantErr                 []string // rỗng là không lỗi
	}{
		{name: "A trống trống", config: a, want: installPlan{id: a, writeStore: true, writePostgres: true}},
		{name: "trống cả ba", want: installPlan{id: fresh, writeStore: true, writePostgres: true, printID: true}},
		{name: "A A A", config: a, postgres: a, store: a, want: installPlan{id: a}},
		{name: "A trống A", config: a, store: a, want: installPlan{id: a, writePostgres: true}},
		{name: "trống trống A", store: a, want: installPlan{id: a, writePostgres: true, printID: true}},
		{name: "trống A A", postgres: a, store: a, want: installPlan{id: a, printID: true}},
		{name: "A A trống", config: a, postgres: a, wantErr: []string{a.String(), "-new-store"}},
		{name: "trống A trống", postgres: a, wantErr: []string{a.String(), "-new-store"}},
		{name: "A A trống với -new-store", config: a, postgres: a, newStore: true, want: installPlan{id: a, writeStore: true}},
		{
			name: "trống A trống với -new-store", postgres: a, newStore: true,
			want: installPlan{id: a, writeStore: true, printID: true},
		},
		{name: "A B bất kỳ", config: a, postgres: b, store: b, wantErr: []string{a.String(), b.String()}},
		{name: "A B trống", config: a, postgres: b, newStore: true, wantErr: []string{a.String(), b.String()}},
		{name: "A bất kỳ B", config: a, store: b, wantErr: []string{a.String(), b.String()}},
		{name: "A A B", config: a, postgres: a, store: b, wantErr: []string{a.String(), b.String(), "ClickHouse"}},
		{name: "trống A B", postgres: a, store: b, wantErr: []string{a.String(), b.String()}},
		{
			name: "kiểu cài khác với PostgreSQL", config: a, postgres: a, store: a, storedProfile: install.Cluster,
			wantErr: []string{`"lab"`, `"cluster"`},
		},
		{
			name: "vừa khác mã vừa khác kiểu cài thì báo cả hai", config: a, postgres: b, storedProfile: install.Single,
			wantErr: []string{a.String(), b.String(), `"single"`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stored := tt.storedProfile
			if stored == "" {
				stored = install.Lab
			}
			got, err := resolveInstall(installState{
				config: tt.config, postgres: tt.postgres, store: tt.store,
				profile: install.Lab, storedProfile: stored, newStore: tt.newStore,
			}, func() (uuid.UUID, error) { return fresh, nil })
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Fatalf("resolveInstall: %v", err)
				}
				if got != tt.want {
					t.Errorf("resolveInstall = %+v, muốn %+v", got, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("resolveInstall = %+v, muốn lỗi", got)
			}
			for _, w := range tt.wantErr {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("lỗi = %q, muốn nêu %s", err, w)
				}
			}
		})
	}
}

// TestResolveInstallNoRandom: không sinh được mã (nguồn ngẫu nhiên hỏng) là lỗi, không dùng mã 0.
func TestResolveInstallNoRandom(t *testing.T) {
	t.Parallel()
	broken := errors.New("no entropy")
	_, err := resolveInstall(installState{profile: install.Lab}, func() (uuid.UUID, error) { return uuid.Nil, broken })
	if !errors.Is(err, broken) {
		t.Errorf("resolveInstall = %v, muốn bọc %v", err, broken)
	}
}

// TestParseInstaller_Demo: -demo không gõ -dir thì vào thư mục riêng của bản thử, không bao giờ rơi vào /etc/siem-go; gõ
// -dir thì giữ đúng thư mục đó; -demo đi với -adopt là lỗi cú pháp.
func TestParseInstaller_Demo(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		args    []string
		dir     string
		wantErr bool
	}{
		{name: "bản thật", args: nil, dir: defaultInstallDir},
		{name: "bản thử", args: []string{"--demo"}, dir: defaultDemoDir},
		{name: "bản thử, thư mục gõ", args: []string{"-demo", "-dir", "/srv/thu"}, dir: "/srv/thu"},
		{name: "bản thử không tiếp quản", args: []string{"-demo", "-adopt"}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o, err := parseInstaller(tt.args, "v1.2.3")
			if tt.wantErr {
				if _, usage := errors.AsType[*UsageError](err); !usage {
					t.Fatalf("parseInstaller = %v, muốn UsageError", err)
				}
				return
			}
			if err != nil || o.Dir != tt.dir || o.Demo != (tt.dir != defaultInstallDir) {
				t.Errorf("parseInstaller = %+v, %v; muốn thư mục %s", o, err, tt.dir)
			}
		})
	}
}
