package app_test

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/alertcase"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/sink"
)

// TestConsumerGroups_Frozen giữ nguyên tên nhóm đọc Kafka khi target đổi tên. Kafka nhớ vị trí đã
// đọc theo tên nhóm: đổi một tên là nhóm mới không có vị trí nào và đọc lại cả 72 giờ log từ đầu.
// Tên ở đây chép từ LLD 03 mục 3.1.
func TestConsumerGroups_Frozen(t *testing.T) {
	t.Parallel()
	got := []string{normalize.Group, sink.Group, alertcase.Group}
	want := []string{"normalizer", "event-sink", "alert-case"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("tên nhóm đọc (-muốn +nhận):\n%s", diff)
	}
}

// TestTargets_MatchArchitectureDoc_F10 so target trong binary với bảng ở docs/kien-truc.md mục
// 3.1. scripts/kien-truc-check.sh so cùng bảng đó ở `make docs-check`; bài này bắt chỗ lệch ngay
// trong `go test`, lúc đang đổi mã.
func TestTargets_MatchArchitectureDoc_F10(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := app.Run(t.Context(), []string{"-list-targets"}, nil, &out); err != nil {
		t.Fatalf("Run(-list-targets) = %v", err)
	}
	if diff := cmp.Diff(documentedTargets(t), strings.Fields(out.String())); diff != "" {
		t.Errorf("target ở docs/kien-truc.md mục 3.1 và trong mã (-tài liệu +mã):\n%s", diff)
	}
}

// documentedTargets trả tên, đã xếp, của những target mà bảng 3.1 nói là đang có trong mã: trạng
// thái "có" hoặc "gỡ (NN)". Dòng "mới (NN)" chưa được có mã. Trạng thái khác là bảng viết sai, và
// một bảng không đọc được dòng nào là bài hỏng chứ không phải khớp.
func documentedTargets(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/kien-truc.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(raw), "\n### 3.1 Target\n")
	if !found {
		t.Fatal("docs/kien-truc.md không còn tiêu đề \"### 3.1 Target\"")
	}
	section, _, _ := strings.Cut(rest, "\n##")
	var names []string
	for line := range strings.Lines(section) {
		cells := strings.Split(strings.TrimSpace(line), "|")
		// Dòng dữ liệu là "| `tên` | … | trạng thái |"; tiêu đề và dòng kẻ không có dấu `.
		if len(cells) < 4 || !strings.HasPrefix(strings.TrimSpace(cells[1]), "`") {
			continue
		}
		name := strings.Trim(strings.TrimSpace(cells[1]), "`")
		switch state := strings.TrimSpace(cells[len(cells)-2]); {
		case state == "có" || strings.HasPrefix(state, "gỡ ("):
			names = append(names, name)
		case !strings.HasPrefix(state, "mới ("):
			t.Errorf("target %q có trạng thái lạ %q", name, state)
		}
	}
	if len(names) == 0 {
		t.Fatal("không đọc được dòng target nào ở docs/kien-truc.md mục 3.1")
	}
	slices.Sort(names)
	return names
}
