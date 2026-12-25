package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/config"
)

// TestPublicSecrets canh hai điều mà phép so của internal/platform/config dựa vào: tệp nhúng có thật
// (rỗng thì phép so luôn cho qua), và không dòng chú thích nào lọt vào danh sách.
func TestPublicSecrets(t *testing.T) {
	t.Parallel()
	got := config.PublicSecrets()
	for _, want := range []string{"lab-only-clickhouse", "lab-only-postgres", "lab-only-alert-api-token-0123456789"} {
		if !slices.Contains(got, want) {
			t.Errorf("PublicSecrets() = %q, muốn có %q", got, want)
		}
	}
	for _, s := range got {
		if s == "" || strings.HasPrefix(s, "#") {
			t.Errorf("PublicSecrets() có phần tử %q, muốn bỏ dòng trống và chú thích", s)
		}
	}
}
