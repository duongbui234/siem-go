//go:build integration

package app_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Topic mà tiến trình chỉ ghi, đang rảnh, bị xoá, để yên 25 giây rồi mới tạo lại: client không báo
// gì (LLD 02 mục 3.6). Guard là thứ duy nhất thấy, và cả tiến trình thoát với lỗi nêu topic. Ở đây
// là events.norm của normalizer khi không có log nào tới.
func TestGuard_RecreatedAfterSilence(t *testing.T) {
	t.Parallel()
	prefix := testkit.Name(t, "guard") + "-"
	names := kafkax.NewNames(prefix)
	for _, topic := range []string{names.IngestRaw, names.EventsNorm, names.IngestRawDLQ} {
		testkit.CreateTopic(t, topic, 1)
	}
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "normalizer")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	registry := filepath.Join(t.TempDir(), "registry.yaml")
	if err := os.WriteFile(registry, []byte("sources: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"SIEM_INSTALL_ID=6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10",
		"SIEM_INSTALL_PROFILE=lab",
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
		"SIEM_NORMALIZER_REGISTRY_FILE=" + registry,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l := newPipeListener()
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, []string{"-target=normalizer"}, env, io.Discard,
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		_ = l.Close()
	}()
	a := newAdmin(t, l)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if code, _ := a.get("/readyz"); code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("/readyz không trả 200 sau 10 s")
		}
	}

	// Guard hỏi ngay lúc chạy; chờ nó nhớ mã trước khi xoá.
	time.Sleep(2 * time.Second)
	testkit.DeleteTopic(t, names.EventsNorm)
	select {
	case err := <-done:
		t.Fatalf("Run = %v khi topic chỉ bị xoá, muốn vẫn chạy", err)
	case <-time.After(25 * time.Second):
	}
	testkit.CreateTopic(t, names.EventsNorm, 1)

	select {
	case err := <-done:
		t.Logf("app.Run = %v", err)
		if !errors.Is(err, kafkax.ErrTopicRecreated) || !strings.Contains(err.Error(), "topic guard: topic "+names.EventsNorm) {
			t.Fatalf("Run = %v, muốn Guard báo ErrTopicRecreated của topic %s", err, names.EventsNorm)
		}
		if app.ExitCode(err) != 1 {
			t.Errorf("mã thoát = %d, muốn 1", app.ExitCode(err))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("tiến trình vẫn chạy 30 s sau khi topic được tạo lại")
	}
}
