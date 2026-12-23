//go:build integration

package e2e_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/sink"
)

// crashEnv đánh dấu tiến trình con của TestNormalizer_KilledBetweenProduceAndCommit_INV11. Không đặt
// thì TestCrashHelper bỏ qua.
const crashEnv = "E2E_KILL_BEFORE_COMMIT"

// TestNormalizer_KilledBetweenProduceAndCommit_INV11: normalizer bị SIGKILL sau khi events.norm đã
// nhận đầu ra và trước khi offset của lô được commit, đúng khe mà "ít nhất một lần" trả giá bằng
// dòng trùng. Tiến trình sau đọc lại lô đó: kho có dòng trùng ở vị trí Kafka khác, còn số event_id
// khác nhau vẫn đúng bằng số log đã gửi. ingest-gateway và event-sink chạy trong tiến trình test; chỉ
// normalizer là tiến trình con, nên chỉ nó chết.
func TestNormalizer_KilledBetweenProduceAndCommit_INV11(t *testing.T) {
	t.Parallel()
	const sent = 200
	in := newInstall(t)
	names := kafkax.NewNames(in.prefix)
	group := kafkax.Group(in.prefix, normalize.Group)
	adm := testkit.Admin(t)

	front := in.startTarget(t, "ingest-gateway")
	in.startTarget(t, "event-sink")
	front.send(t, 0, sent)
	// Syslog không trả lời: chờ cả 200 bản ghi nằm trong ingest.raw rồi mới bật normalizer, để lô
	// đầu của nó chắc chắn có việc.
	eventually(t, "200 bản ghi trong ingest.raw", 30*time.Second, func() bool {
		return records(t, adm, names.IngestRaw) == sent
	})

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCrashHelper$", "-test.v") //nolint:gosec // G204: chính binary test này
	child.Env = append(append(os.Environ(), in.env...), crashEnv+"=1")
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("tiến trình con kết thúc với %v, muốn SIGKILL:\n%s", err, out)
	}

	// Đúng khe: đã ghi ra, chưa commit gì. Sai một trong hai thì bài không chứng minh được gì.
	produced := records(t, adm, names.EventsNorm)
	if produced == 0 {
		t.Fatalf("lúc chết events.norm trống: tiến trình chết trước khi ghi\n%s", out)
	}
	t.Logf("tiến trình con chết sau khi ghi %d/%d bản ghi vào events.norm, chưa commit", produced, sent)
	offsets, err := adm.FetchOffsets(t.Context(), group)
	if err != nil {
		t.Fatalf("đọc offset của %s: %v", group, err)
	}
	offsets.Each(func(o kadm.OffsetResponse) {
		if o.At > 0 {
			t.Fatalf("lúc chết nhóm đã commit %s[%d] tới %d: tiến trình chết sau commit", o.Topic, o.Partition, o.At)
		}
	})

	// Thành viên đã chết còn trong nhóm tới khi hết session timeout (45 s), nên bản mới phải chờ.
	after := in.startTarget(t, "normalizer")
	eventually(t, "normalizer đọc hết ingest.raw", 90*time.Second, func() bool {
		return drained(t, adm, group, names.IngestRaw)
	})
	// normalizer chỉ commit sau khi ghi xong, nên lúc này events.norm đã có đủ đầu ra.
	eventually(t, "event-sink đọc hết events.norm", 60*time.Second, func() bool {
		return drained(t, adm, kafkax.Group(in.prefix, sink.Group), names.EventsNorm)
	})

	if got := records(t, adm, names.EventsNorm); got != sent+produced {
		t.Errorf("events.norm có %d bản ghi, muốn %d đã gửi + %d của tiến trình chết", got, sent, produced)
	}
	rows, unique := after.stored(t)
	t.Logf("kho: %d dòng, %d event_id khác nhau", rows, unique)
	if unique != sent || rows != uint64(sent+produced) { //nolint:gosec // G115: không âm
		t.Errorf("kho có %d dòng, %d event_id khác nhau; muốn %d dòng và %d event_id", rows, unique, sent+produced, sent)
	}

	// Mỗi event_id trùng nằm ở hai vị trí Kafka khác nhau: hai bản ghi, không phải một bản ghi vào kho hai lần.
	res, err := after.search.Query(t.Context(),
		"SELECT count(), uniqExact(partition, offset) FROM events GROUP BY event_id HAVING count() > 1", nil)
	if err != nil {
		t.Fatalf("đọc dòng trùng: %v", err)
	}
	defer func() { _ = res.Close() }()
	var duplicated int64
	for res.Next() {
		var copies, positions uint64
		if err := res.Scan(&copies, &positions); err != nil {
			t.Fatalf("đọc dòng trùng: %v", err)
		}
		duplicated++
		if copies != 2 || positions != 2 {
			t.Errorf("một event_id có %d dòng ở %d vị trí, muốn 2 dòng ở 2 vị trí", copies, positions)
		}
	}
	if err := res.Err(); err != nil || duplicated != produced {
		t.Errorf("%d event_id bị trùng, %v; muốn %d", duplicated, err, produced)
	}
}

// TestCrashHelper không phải test: nó là tiến trình con chạy `siem-go -target=normalizer` và tự
// SIGKILL đúng lúc sắp gửi yêu cầu commit đầu tiên. Chèn ở kết nối mạng chứ không thêm móc vào
// normalizer, nên mã chạy là mã sản phẩm nguyên vẹn.
func TestCrashHelper(t *testing.T) {
	if os.Getenv(crashEnv) == "" {
		t.Skip("chỉ chạy như tiến trình con")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	listen := func(string) (net.Listener, error) {
		var lc net.ListenConfig
		return lc.Listen(ctx, "tcp", "127.0.0.1:0")
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return killOnCommit{c}, nil
	}
	err := app.Run(ctx, []string{"-target=normalizer"}, os.Environ(), os.Stdout, app.WithKafkaDial(dial), app.WithListen(listen))
	t.Fatalf("tiến trình con không bị giết, app.Run = %v", err)
}

// killOnCommit là kết nối tới broker: yêu cầu OffsetCommit đầu tiên giết tiến trình thay vì được
// gửi đi. Gọi được từ nhiều goroutine như net.Conn bên dưới.
type killOnCommit struct{ net.Conn }

// Write đọc loại yêu cầu trong khung Kafka trước khi gửi: int32 độ dài, rồi int16 api_key.
// franz-go ghi mỗi yêu cầu bằng một lần Write; nếu bản sau chia nhỏ thì tiến trình không chết và
// bài đỏ ở "muốn SIGKILL", không xanh nhầm.
func (c killOnCommit) Write(b []byte) (int, error) {
	if len(b) >= 6 && binary.BigEndian.Uint16(b[4:6]) == uint16(kmsg.OffsetCommit) { //nolint:gosec // G115: hằng số 8
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {} // không để byte nào rời tiến trình trước khi nhân giết nó
	}
	return c.Conn.Write(b)
}

// records trả tổng số bản ghi đã ghi vào topic, tính bằng offset cuối của mọi partition (topic của
// test không bị xoá bớt).
func records(t *testing.T, adm *kadm.Client, topic string) int64 {
	t.Helper()
	ends, err := adm.ListEndOffsets(t.Context(), topic)
	if err != nil {
		t.Fatalf("đọc offset cuối của %s: %v", topic, err)
	}
	n := int64(0)
	for _, p := range ends[topic] {
		n += p.Offset
	}
	return n
}

// eventually thăm ok 200 ms một lần tới khi đúng; quá limit thì hỏng bài, nêu việc đang chờ.
func eventually(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !ok(); {
		if time.Now().After(deadline) {
			t.Fatalf("sau %s vẫn chưa được: %s", limit, what)
		}
		select {
		case <-t.Context().Done():
			t.Fatalf("test bị huỷ khi đang chờ: %s", what)
		case <-time.After(200 * time.Millisecond):
		}
	}
}
