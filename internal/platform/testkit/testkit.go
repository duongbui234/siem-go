// Package testkit dựng phụ thuộc thật cho test integration trên lab Compose đang chạy
// (`make lab-up`): mỗi test có topic, schema, database tên ngẫu nhiên riêng, dọn bằng t.Cleanup
// (ddevtk chốt seam 12/12/2026). Kèm CA tạm cho test mTLS (PKI) và đường mạng giả (Proxy, Dialer),
// hai thứ này không cần lab. Chỉ import từ tệp _test.go (depguard).
//
// Địa chỉ mặc định theo bảng cổng lab (plan.md mục 7); CI hay máy khác đổi bằng
// SIEM_TEST_KAFKA_BROKERS, SIEM_TEST_POSTGRES_DSN, SIEM_TEST_CLICKHOUSE_ADDR,
// SIEM_TEST_CLICKHOUSE_HTTP.
package testkit

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	defaultBrokers = "localhost:19092,localhost:29092,localhost:39092"
	// Mật khẩu lab là giá trị công khai, có trong config/known-public-secrets.txt.
	defaultPostgresDSN = "postgres://siem_lab:lab-only-postgres@localhost:5433/siem?sslmode=disable" //nolint:gosec // G101: mật khẩu lab công khai, không phải bí mật
	labHint            = "lab chưa chạy hoặc sai địa chỉ: chạy `make lab-up`"
	setupTimeout       = 30 * time.Second
	// dropTimeout là hạn xoá một database lúc dọn. Dài hơn setupTimeout nhiều vì DROP DATABASE của PostgreSQL ép một
	// checkpoint, mà lúc hàng chục bài chạy song song đã đo checkpoint tới 134 giây: hạn 30 giây từng cắt ngang 596 lệnh
	// xoá, để lại database hỏng chiếm đĩa lab.
	dropTimeout = 5 * time.Minute
	// staleAfter là tuổi mà một database test còn lại được coi là rác của một lượt bị giết (Ctrl-C, go test quá hạn),
	// là lúc Cleanup không chạy: không lượt test nào chạy lâu thế.
	staleAfter = 6 * time.Hour
)

// Name trả tên "<prefix>_<16 hex>" cho topic, database, schema của một test. Bảy chữ số hex đầu là số phút kể từ
// 1970, chín chữ sau ngẫu nhiên. Giờ tạo nằm ngay trong tên để lượt sau biết cái nào là rác (sweep.go): PostgreSQL,
// ClickHouse và Kafka không có chung một cách nào để hỏi giờ tạo, Kafka còn không ghi nó.
func Name(t testing.TB, prefix string) string {
	t.Helper()
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("testkit.Name: %v", err)
	}
	return nameAt(prefix, time.Now(), binary.BigEndian.Uint64(b))
}

// KafkaBrokers trả danh sách broker của lab.
func KafkaBrokers() []string {
	return strings.Split(envOr("SIEM_TEST_KAFKA_BROKERS", defaultBrokers), ",")
}

// client tạo một client franz-go nối tới lab với opts thêm vào, đóng khi test xong. Đây là chỗ duy
// nhất testkit gọi kgo.NewClient, để mọi client của test cùng một chính sách.
//
// Luôn nén zstd như mã sản phẩm: mặc định của franz-go là snappy, và một khối snappy đã làm broker
// Kafka 4.4.0 chết giữa lượt test (TD-25). opts đứng sau nên đè được mặc định khi một bài cần.
func client(t testing.TB, opts ...kgo.Opt) *kgo.Client {
	t.Helper()
	base := []kgo.Opt{
		kgo.SeedBrokers(KafkaBrokers()...),
		kgo.ProducerBatchCompression(kgo.ZstdCompression()),
	}
	cl, err := kgo.NewClient(append(base, opts...)...)
	if err != nil {
		t.Fatalf("testkit: client Kafka: %v", err)
	}
	t.Cleanup(cl.Close)
	return cl
}

// Producer trả client để một bài tự đặt bản ghi vào topic, đóng khi test xong. Dùng khi bài cần
// điều mà kafkax không cho làm, ví dụ chọn partition bằng kgo.RecordPartitioner; còn lại thì dùng
// kafkax.Producer, là thứ sản phẩm chạy.
func Producer(t testing.TB, opts ...kgo.Opt) *kgo.Client {
	t.Helper()
	return client(t, opts...)
}

// Consumer trả client đọc topic từ đầu, không thuộc nhóm nào nên không commit gì, đóng khi test
// xong. Bài dùng nó để nhìn thẳng vào topic mà không đụng offset của nhóm đang được thử.
func Consumer(t testing.TB, topic string, opts ...kgo.Opt) *kgo.Client {
	t.Helper()
	base := []kgo.Opt{kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart())}
	return client(t, append(base, opts...)...)
}

// Admin trả client quản trị (tạo, xoá topic, đọc offset của nhóm), đóng khi test xong.
func Admin(t testing.TB) *kadm.Client {
	t.Helper()
	return kadm.NewClient(client(t))
}

// FetchOffsets trả offset đã commit của group. Trên cụm vừa dựng, broker chưa có coordinator cho
// nhóm (topic __consumer_offsets được tạo ở lần dùng đầu) và trả lỗi tạm thời
// COORDINATOR_NOT_AVAILABLE, thấy trên CI. Nên lỗi tạm thời thì hỏi lại tới 30 s; lỗi khác, hay
// quá hạn, thì t.Fatalf.
func FetchOffsets(t testing.TB, adm *kadm.Client, group string) kadm.OffsetResponses {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; {
		offsets, err := adm.FetchOffsets(t.Context(), group)
		if err == nil {
			return offsets
		}
		if !kerr.IsRetriable(err) || time.Now().After(deadline) {
			t.Fatalf("testkit.FetchOffsets %s: %v", group, err)
		}
		select {
		case <-t.Context().Done():
			t.Fatalf("testkit.FetchOffsets %s: %v", group, t.Context().Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Topic tạo topic tên ngẫu nhiên và trả tên, xem CreateTopic.
func Topic(t testing.TB, partitions int32) string {
	t.Helper()
	name := Name(t, "test")
	CreateTopic(t, name, partitions)
	return name
}

// CreateTopic tạo topic tên name với cấu hình mặc định của broker (RF 3, min.insync.replicas 2 trên
// lab) và xoá khi test xong. Chỉ trả về khi TỪNG broker đã thấy đủ partition, bản chính và bản
// sao, và leader đã nhận việc, nên lần ghi hay đọc ngay sau đó không gặp broker chưa biết topic
// (TD-22). Bài cần tự chọn tên (ghi trước khi topic có) thì gọi thẳng hàm này, còn lại dùng Topic.
func CreateTopic(t testing.TB, name string, partitions int32) {
	t.Helper()
	cl := client(t)
	adm := kadm.NewClient(cl)
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	resp, err := adm.CreateTopic(ctx, partitions, -1, nil, name)
	if err == nil {
		err = resp.Err
	}
	if err != nil {
		t.Fatalf("testkit.CreateTopic: tạo %s: %v (%s)", name, err, labHint)
	}
	// Đăng ký xoá trước khi chờ: chờ mà hỏng thì topic vẫn được dọn.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
		defer cancel()
		if _, err := adm.DeleteTopics(ctx, name); err != nil {
			t.Logf("testkit.CreateTopic: xoá %s: %v", name, err)
		}
	})
	if err := waitTopic(ctx, cl, name, int(partitions), int(resp.ReplicationFactor)); err != nil {
		t.Fatalf("testkit.CreateTopic: %s: %v (%s)", name, err, labHint)
	}
}

// DeleteTopic xoá topic tên name và chỉ trả về khi TỪNG broker đã thôi thấy nó, để CreateTopic cùng
// tên ngay sau đó không gặp broker còn giữ metadata của đời trước. Bài dùng nó để dựng lại tình
// huống topic bị xoá rồi tạo lại.
func DeleteTopic(t testing.TB, name string) {
	t.Helper()
	cl := client(t)
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	resp, err := kadm.NewClient(cl).DeleteTopics(ctx, name)
	if err == nil {
		err = resp.Error()
	}
	if err != nil {
		t.Fatalf("testkit.DeleteTopic: xoá %s: %v (%s)", name, err, labHint)
	}
	for i, b := range cl.SeedBrokers() {
		for {
			got, err := topicMetadata(ctx, b, name)
			if err == nil && errors.Is(kerr.ErrorForCode(got.ErrorCode), kerr.UnknownTopicOrPartition) {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("testkit.DeleteTopic: broker %s vẫn thấy topic %s (%v)", KafkaBrokers()[i], name, err)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
}

// WaitTopic chặn tới khi mọi broker biết topic name với đủ partitions partition, mỗi partition đủ
// replicas bản sao đồng bộ, và leader của mọi partition đã nhận việc. Dùng cho topic do mã đang
// thử tạo (siemctl); topic do testkit tạo đã được chờ sẵn (TD-22).
func WaitTopic(t testing.TB, name string, partitions int32, replicas int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	if err := waitTopic(ctx, client(t), name, int(partitions), replicas); err != nil {
		t.Fatalf("testkit.WaitTopic: %s: %v (%s)", name, err, labHint)
	}
}

// waitTopic chặn tới khi mọi broker trong KafkaBrokers() trả metadata của topic với đủ partition,
// mỗi partition có bản chính và đủ replicas bản sao đang đồng bộ, rồi tới khi các bản chính nhận
// việc thật (waitServing). Hết hạn của ctx thì trả lỗi nêu tên broker còn thiếu và thiếu gì.
//
// Hỏi thẳng từng broker vì mỗi broker có bản metadata riêng, cập nhật sau bộ điều khiển một khoảng;
// hỏi "cụm" thì franz-go chọn một broker bất kỳ và không nói gì về các broker còn lại.
func waitTopic(ctx context.Context, cl *kgo.Client, name string, partitions, replicas int) error {
	addrs := KafkaBrokers()
	// SeedBrokers trả tay cầm theo đúng thứ tự địa chỉ đã đưa vào SeedBrokers().
	for i, b := range cl.SeedBrokers() {
		gap := topicGap(ctx, b, name, partitions, replicas)
		for gap != "" {
			select {
			case <-ctx.Done():
				return fmt.Errorf("broker %s chưa thấy đủ topic: %s", addrs[i], gap)
			case <-time.After(20 * time.Millisecond):
			}
			gap = topicGap(ctx, b, name, partitions, replicas)
		}
	}
	return waitServing(ctx, cl, name, partitions)
}

// waitServing chặn tới khi leader của mọi partition trả lời được câu hỏi offset cuối. Cần thêm bước
// này vì broker công bố metadata "tôi là leader" trước khi dựng xong partition: trong khe đó, tới
// vài trăm mili giây khi broker bận, nó trả NOT_LEADER_FOR_PARTITION. Client của sản phẩm tự thử
// lại, còn bài thử hỏi offset một lần thì đỏ. Hết hạn của ctx thì trả lỗi cuối cùng của Kafka.
func waitServing(ctx context.Context, cl *kgo.Client, name string, partitions int) error {
	adm := kadm.NewClient(cl) // dùng chung kết nối của cl, không đóng
	for {
		ends, err := adm.ListEndOffsets(ctx, name)
		if err == nil {
			err = ends.Error()
		}
		if err == nil && len(ends[name]) == partitions {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("bản chính chưa nhận việc: trả lời %d/%d partition, lỗi %w", len(ends[name]), partitions, errors.Join(err, ctx.Err()))
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// topicGap hỏi một broker về topic và trả mô tả chỗ còn thiếu; chuỗi rỗng là đủ. Lỗi mạng cũng là
// một "chỗ thiếu" chứ không dừng ngay: broker vừa khởi động lại thì hỏi lại là được, còn broker
// chết thì hết hạn và lỗi mang tên nó.
func topicGap(ctx context.Context, b *kgo.Broker, name string, partitions, replicas int) string {
	got, err := topicMetadata(ctx, b, name)
	if err != nil {
		return err.Error()
	}
	if err := kerr.ErrorForCode(got.ErrorCode); err != nil {
		return err.Error()
	}
	if len(got.Partitions) != partitions {
		return fmt.Sprintf("có %d partition, muốn %d", len(got.Partitions), partitions)
	}
	for _, p := range got.Partitions {
		if p.Leader < 0 || len(p.Replicas) != replicas || len(p.ISR) != replicas {
			return fmt.Sprintf("partition %d: bản chính %d, %d bản sao, %d đang đồng bộ, muốn %d",
				p.Partition, p.Leader, len(p.Replicas), len(p.ISR), replicas)
		}
	}
	return ""
}

// PostgresDSN trả DSN của database siem trên lab, với quyền quản trị của lab.
func PostgresDSN() logging.Secret {
	return logging.Secret(envOr("SIEM_TEST_POSTGRES_DSN", defaultPostgresDSN))
}

// PostgresSchema tạo schema tên ngẫu nhiên, trả DSN có search_path trỏ vào nó,
// và xoá schema (CASCADE) khi test xong.
func PostgresSchema(t testing.TB) (logging.Secret, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresSchema: kết nối: %v (%s)", err, labHint)
	}
	schema := Name(t, "test")
	// Tên schema do Name sinh (chữ thường, số, gạch dưới) nên Sanitize chỉ là phòng thủ.
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("testkit.PostgresSchema: tạo %s: %v", schema, err)
	}
	_ = conn.Close(ctx) // kết nối chỉ dùng để tạo schema
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
		defer cancel()
		conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
		if err != nil {
			t.Logf("testkit.PostgresSchema: kết nối để xoá %s: %v", schema, err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Logf("testkit.PostgresSchema: xoá %s: %v", schema, err)
		}
	})

	u, err := url.Parse(PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresSchema: DSN lab không phải URL: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return logging.Secret(u.String()), schema
}

// PostgresDatabase tạo database tên ngẫu nhiên, trả DSN quản trị trỏ vào nó, và xoá database
// (WITH FORCE, cắt kết nối còn mở) khi test xong. Dùng cho test cần schema siem mà không đụng
// database siem dùng chung của lab. Role là của
// cả cụm nên không dọn: bootstrap.sql tạo chúng lặp lại được. Xoá không được thì bài đỏ: database sót lại không ai thấy
// cho tới khi đầy đĩa. Lần gọi đầu của mỗi tiến trình test còn dọn rác của những lượt trước (sweepStale).
func PostgresDatabase(t testing.TB) (logging.Secret, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresDatabase: kết nối: %v (%s)", err, labHint)
	}
	defer func() { _ = conn.Close(ctx) }()
	sweepOnce.Do(func() { sweepStale(t) })
	name := Name(t, "test")
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatalf("testkit.PostgresDatabase: tạo %s: %v", name, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), dropTimeout)
		defer cancel()
		conn, err := pgx.Connect(ctx, PostgresDSN().Reveal())
		if err != nil {
			t.Errorf("testkit.PostgresDatabase: kết nối để xoá %s: %v", name, err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Errorf("testkit.PostgresDatabase: xoá %s: %v", name, err)
		}
	})
	return withDatabase(t, PostgresDSN(), name), name
}

// PostgresDSNAs trả DSN tới database của dsn nhưng đăng nhập bằng user, password khác: test
// quyền dùng nó để kết nối bằng role dịch vụ.
func PostgresDSNAs(t testing.TB, dsn logging.Secret, user string, password logging.Secret) logging.Secret {
	t.Helper()
	u, err := url.Parse(dsn.Reveal())
	if err != nil {
		t.Fatalf("testkit.PostgresDSNAs: DSN không phải URL: %v", err)
	}
	u.User = url.UserPassword(user, password.Reveal())
	return logging.Secret(u.String())
}

func withDatabase(t testing.TB, dsn logging.Secret, name string) logging.Secret {
	t.Helper()
	u, err := url.Parse(dsn.Reveal())
	if err != nil {
		t.Fatalf("testkit: DSN lab không phải URL: %v", err)
	}
	u.Path = "/" + name
	return logging.Secret(u.String())
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// topicMetadata hỏi riêng broker b về topic name, không cho tự tạo. Lỗi trả về là lỗi hỏi (mạng,
// câu trả lời lạ); lỗi của topic nằm trong ErrorCode của kết quả.
func topicMetadata(ctx context.Context, b *kgo.Broker, name string) (kmsg.MetadataResponseTopic, error) {
	req := kmsg.NewPtrMetadataRequest()
	rt := kmsg.NewMetadataRequestTopic()
	rt.Topic = &name
	req.Topics = append(req.Topics, rt)
	req.AllowAutoTopicCreation = false
	resp, err := req.RequestWith(ctx, b)
	if err != nil {
		return kmsg.MetadataResponseTopic{}, fmt.Errorf("không trả lời: %w", err)
	}
	if len(resp.Topics) != 1 {
		return kmsg.MetadataResponseTopic{}, fmt.Errorf("trả về %d topic", len(resp.Topics))
	}
	return resp.Topics[0], nil
}
