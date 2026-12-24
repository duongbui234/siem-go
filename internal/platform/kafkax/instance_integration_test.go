//go:build integration

package kafkax_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// static tạo consumer là thành viên có tên (group.instance.id) của nhóm.
func static(t *testing.T, group, topic, instance string) *kafkax.Consumer {
	t.Helper()
	c, err := kafkax.NewConsumer(kafkax.Config{Brokers: testkit.KafkaBrokers(), ClientID: "kafkax-test", InstanceID: instance}, group, topic)
	if err != nil {
		t.Fatalf("NewConsumer: %v", err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

// produced ghi n bản ghi rec-0… vào một topic mới một partition, và trả topic cùng hàm ghi thêm.
func produced(t *testing.T, n int) (topic string, more func(n int)) {
	t.Helper()
	topic = testkit.Topic(t, 1)
	p, err := kafkax.NewProducer(kafkax.Config{Brokers: testkit.KafkaBrokers()})
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(p.Close)
	more = func(n int) {
		t.Helper()
		if err := p.ProduceSync(t.Context(), records(topic, n)...); err != nil {
			t.Fatalf("ProduceSync: %v", err)
		}
	}
	more(n)
	return topic, more
}

// TestInstance_RestartResumes: thành viên có tên đi mà không rời nhóm (đóng client hay chết đều
// vậy), bản mới cùng tên nhận lại partition ngay thay vì chờ hết session timeout 45 giây.
func TestInstance_RestartResumes(t *testing.T) {
	t.Parallel()
	topic, more := produced(t, 2)
	group := testkit.Name(t, "group")

	first := static(t, group, topic, "may-1")
	got := pollN(t, first, 2)
	if err := first.Commit(t.Context(), got...); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	first.Close(t.Context())
	more(1)

	begin := time.Now()
	second := static(t, group, topic, "may-1")
	if diff := cmp.Diff([]string{"rec-0"}, values(pollN(t, second, 1))); diff != "" {
		t.Errorf("sau khi bật lại (-muốn +nhận):\n%s", diff)
	}
	took := time.Since(begin)
	t.Logf("đọc tiếp sau %s", took.Round(time.Millisecond))
	if took > 10*time.Second {
		t.Errorf("đọc tiếp sau %s, muốn dưới 10 giây", took)
	}
}

// TestInstance_DuplicateIsFatal: hai tiến trình cùng tên thì bản cũ bị broker loại. Đọc tiếp hay vào
// lại nhóm là giành chỗ của bản mới mãi, nên lỗi phải bảo người gọi dừng và nêu tên trùng.
func TestInstance_DuplicateIsFatal(t *testing.T) {
	t.Parallel()
	topic, more := produced(t, 1)
	group := testkit.Name(t, "group")

	old := static(t, group, topic, "may-1")
	got := pollN(t, old, 1)
	old.AllowRebalance()
	fresh := static(t, group, topic, "may-1")
	// Chưa commit gì, nên bản mới đọc lại từ đầu; đọc được nghĩa là nó đã giữ chỗ.
	pollN(t, fresh, 1)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var err error
	for err == nil && ctx.Err() == nil {
		_, err = old.Poll(ctx)
		old.AllowRebalance()
	}
	if !errors.Is(err, kafkax.ErrDuplicateInstance) || !kafkax.Unusable(err) || errclass.Of(err) != errclass.Bug {
		t.Fatalf("Poll của bản cũ = %v (nhóm %v); muốn ErrDuplicateInstance, không đọc tiếp được", err, errclass.Of(err))
	}
	if !strings.Contains(err.Error(), `"may-1"`) {
		t.Errorf("lỗi không nêu tên trùng: %v", err)
	}
	// Commit của bản cũ cũng bị từ chối bằng đúng lỗi đó, không phải ErrFenced: sink vào lại nhóm khi
	// gặp ErrFenced.
	for name, err := range map[string]error{
		"Commit":          old.Commit(t.Context(), got...),
		"CommitPositions": old.CommitPositions(t.Context(), []kafkax.Position{{Topic: topic, Partition: 0, Offset: 1}}),
	} {
		if !errors.Is(err, kafkax.ErrDuplicateInstance) || errors.Is(err, kafkax.ErrFenced) {
			t.Errorf("%s của bản cũ = %v; muốn ErrDuplicateInstance và không phải ErrFenced", name, err)
		}
	}

	// Bản cũ thoát không kéo bản mới theo.
	old.Close(t.Context())
	more(1)
	fresh.AllowRebalance()
	if diff := cmp.Diff([]string{"rec-0"}, values(pollN(t, fresh, 1))); diff != "" {
		t.Errorf("bản mới sau khi bản cũ thoát (-muốn +nhận):\n%s", diff)
	}
}
