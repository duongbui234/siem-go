//go:build integration

package app_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/platform/install"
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
	createTopics(t, install.Lab, names, nil, names.IngestRaw, names.EventsNorm, names.IngestRawDLQ)
	t.Cleanup(func() {
		if _, err := testkit.Admin(t).DeleteGroups(context.Background(), kafkax.Group(prefix, "normalizer")); err != nil {
			t.Logf("xoá nhóm đọc: %v", err)
		}
	})
	env := []string{
		"SIEM_INSTALL_ID=6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10",
		"SIEM_INSTALL_PROFILE=lab",
		"SIEM_INSTALL_DESIGN_EPS=5",
		"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
		"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
		"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
		// PostgreSQL không trả lời: normalizer không bao giờ đọc, đúng ca "topic chỉ ghi, đang rảnh".
		"SIEM_STATE_DIR=" + t.TempDir(),
		"SIEM_POSTGRES_DSN=postgres://siem_app:x@127.0.0.1:1/siem",
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l := newPipeListener()
	done := make(chan error, 1)
	logs := &logBuffer{}
	go func() {
		done <- app.Run(ctx, []string{"-target=normalizer"}, env, logs,
			app.WithListen(func(string) (net.Listener, error) { return l, nil }))
		_ = l.Close()
	}()
	// Dòng log này nghĩa là Guard đã kiểm xong và đã nhớ mã từng topic.
	waitUntil(t, "Guard kiểm xong topic", func() bool {
		return slices.Contains(logs.messages(), "kafka topics verified, reading and writing")
	})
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

// TestGuard_SingleNeedsFlush_INV01: kiểu một máy chỉ có một bản của mỗi bản ghi, nên một topic chính
// thiếu flush.messages=1 nghĩa là 200 được trả khi dữ liệu còn trong bộ nhớ. Guard phải làm cả tiến trình
// dừng, nêu đúng topic và đúng mục, trước khi đọc hay ghi gì. Lab không đặt fsync ở mức broker, nên topic
// bỏ mục đó là topic yếu thật. Ca đối chứng có đủ mục thì đi qua bước kiểm.
func TestGuard_SingleNeedsFlush_INV01(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		weak func(kafkax.Names) string // topic bị bỏ flush.messages; nil: không topic nào
	}{
		{name: "đủ cả hai"},
		{name: "ingest.raw thiếu", weak: func(n kafkax.Names) string { return n.IngestRaw }},
		{name: "events.norm thiếu", weak: func(n kafkax.Names) string { return n.EventsNorm }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			prefix := testkit.Name(t, "flush") + "-"
			names := kafkax.NewNames(prefix)
			weak := ""
			if tt.weak != nil {
				weak = tt.weak(names)
			}
			createTopics(t, install.Single, names, func(s *kafkax.TopicSpec) {
				s.FlushEach = s.Name != weak
			}, names.IngestRaw, names.EventsNorm, names.IngestRawDLQ)
			env := []string{
				"SIEM_INSTALL_ID=6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10",
				"SIEM_INSTALL_PROFILE=single",
				"SIEM_INSTALL_DESIGN_EPS=5",
				"SIEM_INSTALL_DESIGN_LOG_BYTES=310",
				"SIEM_KAFKA_BROKERS=" + strings.Join(testkit.KafkaBrokers(), ","),
				"SIEM_KAFKA_TOPIC_PREFIX=" + prefix,
				// PostgreSQL không trả lời: normalizer không vào nhóm đọc, nên không có nhóm nào phải dọn.
				"SIEM_STATE_DIR=" + t.TempDir(),
				"SIEM_POSTGRES_DSN=postgres://siem_app:x@127.0.0.1:1/siem",
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			l := newPipeListener()
			logs := &logBuffer{}
			done := make(chan error, 1)
			go func() {
				done <- app.Run(ctx, []string{"-target=normalizer"}, env, logs,
					app.WithListen(func(string) (net.Listener, error) { return l, nil }))
				_ = l.Close()
			}()
			if weak == "" {
				waitUntil(t, "Guard kiểm xong topic", func() bool {
					return slices.Contains(logs.messages(), "kafka topics verified, reading and writing")
				})
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Run khi tắt = %v, muốn nil", err)
				}
				return
			}
			select {
			case err := <-done:
				want := "topic " + weak + ": flush.messages is 9223372036854775807, need 1"
				if app.ExitCode(err) != 1 || !strings.Contains(err.Error(), want) {
					t.Errorf("Run = %v (mã %d), muốn mã 1 và lỗi chứa %q", err, app.ExitCode(err), want)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("tiến trình vẫn chạy 30 s với topic %s không fsync", weak)
			}
		})
	}
}
