//go:build integration

package e2e_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/framing"
	"github.com/duongbui234/siem-go/internal/normalize"
	installid "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// foreignID là mã của một bản cài khác, như khi hai bản cài lỡ dùng chung topic.
const foreignID = "0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516"

// rawRecord dựng bản ghi ingest.raw như cửa nhận của bản cài mang mã id ghi cho nguồn web-01 lúc received.
// Bản ghi ghim vào partition 0 (cần producer có kgo.ManualPartitioner), để bài thử biết thứ tự đọc.
func rawRecord(t *testing.T, topic, id string, index uint64, received time.Time) *kgo.Record {
	t.Helper()
	line := "<86>1 " + received.UTC().Format(time.RFC3339Nano) +
		" web-01 sshd 2211 - - Failed password for root from 45.9.1.2 port 40000 ssh2"
	rec := envelope.Build(envelope.Conn{
		Install: uuid.MustParse(id), Auth: ingestv1.SourceAuth_SOURCE_AUTH_MTLS,
		SourceID: "web-01",
		Channel:  ingestv1.Channel_CHANNEL_SYSLOG_TLS, ConnectionID: uuid.NewString(),
	}, index, framing.Frame{Data: []byte(line), OriginalSize: len(line)}, received)
	value, err := proto.Marshal(rec)
	if err != nil {
		t.Fatalf("mã hoá RawRecord: %v", err)
	}
	return &kgo.Record{Topic: topic, Partition: 0, Value: value}
}

// exit chạy app.Run tới khi nó tự trả về và trả lỗi đó; quá 60 s không trả thì bài hỏng.
func (in *install) exit(t *testing.T) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	logs := &syncBuffer{}
	var lc net.ListenConfig
	admin := app.WithListen(func(string) (net.Listener, error) { return lc.Listen(ctx, "tcp", "127.0.0.1:0") })
	err := app.Run(ctx, []string{"-target=all"}, in.env, logs, admin)
	if ctx.Err() != nil {
		t.Fatalf("app.Run không tự dừng sau 60 s (trả %v); log:\n%s", err, logs.String())
	}
	return err
}

// ends trả tổng offset cuối mọi partition của topic, tức số bản ghi đã ghi vào nó.
func ends(t *testing.T, adm *kadm.Client, topic string) int64 {
	t.Helper()
	offsets, err := adm.ListEndOffsets(t.Context(), topic)
	if err != nil {
		t.Fatalf("đọc offset cuối: %v", err)
	}
	var n int64
	for _, p := range offsets[topic] {
		n += p.Offset
	}
	return n
}

// TestNormalize_InstallMismatchStops_INV01: một bản ghi của bản cài khác trong ingest.raw làm
// chương trình dừng, lỗi nêu cả hai mã và toạ độ, không ghi gì xuống dưới và không đẩy gì vào topic
// lỗi, dù khởi động lại năm lần. Khai install.accept_ids rồi chạy lại thì kho đủ, không trùng, và
// số bản ghi được cho qua hiện ở /metrics.
func TestNormalize_InstallMismatchStops_INV01(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	in.stopAuditCopy(t) // bài đòi events.norm trống; jobs chạy cùng tiến trình thì chép nhật ký vào đó
	names := kafkax.NewNames(in.prefix)
	recs := []*kgo.Record{
		rawRecord(t, names.IngestRaw, installID, 0, time.Now()),
		rawRecord(t, names.IngestRaw, foreignID, 1, time.Now()),
		rawRecord(t, names.IngestRaw, installID, 2, time.Now()),
	}
	// Cùng partition: bản lạ đứng giữa hai bản của mình, ở offset 1.
	producer := testkit.Producer(t, kgo.RecordPartitioner(kgo.ManualPartitioner()))
	if err := producer.ProduceSync(t.Context(), recs...).FirstErr(); err != nil {
		t.Fatalf("produce: %v", err)
	}

	adm := testkit.Admin(t)
	for i := range 5 {
		err := in.exit(t)
		if _, ok := errors.AsType[*installid.MismatchError](err); !ok {
			t.Fatalf("lần %d: app.Run = %v, muốn *install.MismatchError", i+1, err)
		}
		for _, want := range []string{installID, foreignID, names.IngestRaw, "partition", "offset 1"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("lỗi %q không nêu %s", err, want)
			}
		}
	}
	for _, topic := range []string{names.EventsNorm, names.IngestRawDLQ} {
		if n := ends(t, adm, topic); n != 0 {
			t.Errorf("%s có %d bản ghi, muốn 0", topic, n)
		}
	}
	offsets := testkit.FetchOffsets(t, adm, kafkax.Group(in.prefix, normalize.Group))
	offsets.Each(func(o kadm.OffsetResponse) {
		if o.Topic == names.IngestRaw && o.At > 0 {
			t.Errorf("normalizer đã commit tới %d ở partition %d, muốn chưa nhích", o.At, o.Partition)
		}
	})

	in.env = append(in.env, "SIEM_INSTALL_ACCEPT_IDS="+foreignID)
	run := in.start(t)
	run.waitStored(t, 3)

	resp, err := http.Get("http://" + run.admin + "/metrics") //nolint:noctx // bài ngắn, cổng cục bộ
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("đọc /metrics: %v", err)
	}
	for _, want := range []string{
		`siem_install_id_accepted_total{target="normalizer"} 1`,
		`siem_install_id_accepted_total{target="event-sink"} 1`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("/metrics thiếu %s", want)
		}
	}
}
