// Package kafkax là client Kafka (franz-go) mang sẵn chính sách của thiết kế, để không
// target nào phải nhớ tự đặt (ADR-0021):
//
//   - Producer chờ acks=all và producer idempotent: ProduceSync chỉ trả nil khi mọi bản ghi
//     đã được đủ bản sao xác nhận. Cửa nhận chỉ Ack nguồn sau đó.
//   - Consumer không tự commit: offset chỉ tiến khi người gọi Commit sau khi đã xử lý xong,
//     nên sập giữa lô thì đọc lại chứ không mất (F-04).
//   - Consumer chặn rebalance trong lúc người gọi xử lý một lô, để partition không bị
//     chuyển sang thành viên khác giữa lúc lô chưa commit.
//   - Consumer gom lô qua nhiều lần đọc (Event Sink) dùng PollHeld và CommitPositions: giữ
//     rebalance suốt lô và ghi được metadata cạnh offset.
package kafkax

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// ErrNoBrokers là lỗi tạo client khi cấu hình không có broker nào.
var ErrNoBrokers = errors.New("kafka brokers not configured")

// ErrTooLarge là lỗi ghi một bản ghi lớn hơn MaxRecordBytes: gửi lại bao nhiêu lần cũng hỏng, nên
// người gọi phải đổi nó thành thứ nhỏ hơn hay bỏ. errclass vẫn thấy lỗi gốc của Kafka bên trong.
var ErrTooLarge = errors.New("record is larger than the kafka record limit")

// bufferBytes và bufferRecords là trần bộ đệm mặc định của producer: byte và số bản ghi đang chờ xác
// nhận (LLD 02 mục 5, INV-10). Số bản ghi đặt cao để trần byte chạm trước.
const (
	bufferBytes   = 64 * mib
	bufferRecords = 1 << 20
)

// ErrBufferFull là lỗi TryProduce khi bộ đệm của producer đã chạm trần: bản ghi không được gửi.
// Lỗi này tạm thời, người gọi trả lỗi "thử lại sau" cho nguồn của mình.
var ErrBufferFull = errors.New("kafka producer buffer is full")

// ErrNotVerified là lỗi Produce khi Config.Ready chưa đóng: topic chưa được kiểm nên chưa gì được
// ghi vào nó. Gặp nó là người gọi quên chờ Await.
var ErrNotVerified = errors.New("kafka topics are not verified yet")

// ErrFenced là lỗi commit khi nhóm không còn coi consumer này là thành viên của lượt chia hiện
// tại: partition có thể đã sang thành viên khác. Người gọi bỏ mọi bản ghi đang giữ, đóng consumer
// rồi tạo lại để đọc từ offset đã commit; thử lại cùng commit không bao giờ thành công.
var ErrFenced = errors.New("consumer fenced from group")

// ErrDuplicateInstance là lỗi đọc hay commit khi một tiến trình khác đã vào nhóm bằng đúng
// group.instance.id của consumer này (FENCED_INSTANCE_ID). Vào lại nhóm không sửa được gì: broker
// giữ chỗ cho bản mới. errclass xếp nó vào Bug, nên tiến trình thoát và người vận hành thấy tên
// trùng.
var ErrDuplicateInstance = errors.New("another process joined the kafka group with the same instance name")

// Config là phần cấu hình Kafka dùng chung.
type Config struct {
	// Brokers là danh sách host:port của cụm.
	Brokers []string
	// ClientID gắn vào mọi yêu cầu để log và metric của broker biết target nào gọi.
	ClientID string
	// Dial thay cách nối TCP tới broker, cho mọi kết nối kể cả tới địa chỉ broker quảng bá. nil là
	// mặc định của franz-go. Chỉ test đặt, để làm nghẽn hay cắt Kafka giữa chừng (testkit.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// InstanceID là tên cố định của tiến trình (khoá cấu hình instance), chỉ consumer dùng, thành
	// group.instance.id. Đặt thì bản bật lại cùng tên nhận lại partition ngay; đổi lại, bản tắt hẳn
	// giữ chỗ tới hết session timeout (45 giây) vì không báo rời nhóm. Rỗng: thành viên không tên.
	InstanceID string
	// PartitionFetch là trần byte (đã nén) của một partition trong một lần đọc, chỉ consumer dùng; 0 là mặc
	// định của franz-go, 1 MiB. Broker vẫn trả trọn một khối lớn hơn trần. Hạ nó khi một lần Poll không
	// được kéo về quá nhiều việc.
	PartitionFetch int32
	// Ready chặn mọi lần đọc và ghi bản ghi của client tới khi kênh đóng: app đặt kênh của Guard
	// vào đây, nên không target nào đụng dữ liệu trước khi topic được kiểm (LLD 02 mục 3.5). nil
	// là không chặn: siemctl, test, và tiến trình không có Guard.
	Ready <-chan struct{}
}

// Await chờ ready đóng; ready nil thì đi qua ngay. Trả lỗi của ctx nếu ctx huỷ trước. Cho người
// dùng Config.Ready mà phải chờ trước cả khi gọi client, như ingest chờ trước khi đọc socket.
// Nhiều goroutine chờ cùng một kênh được; đóng kênh đánh thức tất cả.
func Await(ctx context.Context, ready <-chan struct{}) error {
	if ready == nil {
		return nil
	}
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// opts là các tuỳ chọn franz-go chung của mọi client trong gói này.
func (c Config) opts() []kgo.Opt {
	opts := []kgo.Opt{kgo.SeedBrokers(c.Brokers...)}
	if c.ClientID != "" {
		opts = append(opts, kgo.ClientID(c.ClientID))
	}
	if c.Dial != nil {
		opts = append(opts, kgo.Dialer(c.Dial))
	}
	return opts
}

// passable báo ready đã đóng (hay nil) mà không chờ.
func passable(ready <-chan struct{}) bool {
	if ready == nil {
		return true
	}
	select {
	case <-ready:
		return true
	default:
		return false
	}
}

// Record là một bản ghi Kafka: topic, partition, khoá, giá trị, offset. Đây là tên khác của kgo.Record,
// không phải kiểu mới, nên gán qua lại không cần đổi và không chép. Nhờ nó, ngoài errclass không gói
// nào của sản phẩm phải import franz-go (ADR-0021; luật depguard "kafka" canh).
type Record = kgo.Record

// Header là một header của bản ghi Kafka. Tên khác của kgo.RecordHeader, cùng lý do với Record: gói sản phẩm ghi
// header mà không phải import franz-go.
type Header = kgo.RecordHeader

// Producer ghi bản ghi và chờ xác nhận.
type Producer struct {
	cl    *kgo.Client
	ready <-chan struct{} // Config.Ready
}

// ProducerOption chỉnh producer cho riêng một target; target không truyền gì thì giữ mặc định của
// NewProducer.
type ProducerOption struct{ opts []kgo.Opt }

// Linger là thời gian producer chờ gom thêm bản ghi vào một lô trước khi gửi.
func Linger(d time.Duration) ProducerOption { return ProducerOption{[]kgo.Opt{kgo.ProducerLinger(d)}} }

// BufferLimit đặt trần bộ đệm của producer: tổng byte (khoá, giá trị, header) và số bản ghi đang
// chờ xác nhận. Chạm trần thì Produce chặn. Không truyền thì là 64 MiB và 1.048.576 bản ghi. Một bản
// ghi lớn hơn maxBytes bị bỏ với ErrTooLarge.
func BufferLimit(maxBytes, maxRecords int) ProducerOption {
	return ProducerOption{[]kgo.Opt{kgo.MaxBufferedBytes(maxBytes), kgo.MaxBufferedRecords(maxRecords)}}
}

// KeepPartition cho bản ghi ghi vào topic đi đúng partition đặt ở Record.Partition; topic khác giữ cách
// chia mặc định (có khoá thì băm khoá, không khoá thì rải). Người gọi phải biết topic có đủ số
// partition: số ngoài khoảng làm bản ghi hỏng, và Guard kiểm số đó lúc khởi động. Truyền hai lần
// thì chỉ topic sau cùng được giữ partition.
func KeepPartition(topic string) ProducerOption {
	return ProducerOption{[]kgo.Opt{kgo.RecordPartitioner(keepPartitioner{
		topic: topic,
		// Đúng mặc định của franz-go: đổi cách chia của các topic khác không phải ý ở đây.
		other: kgo.UniformBytesPartitioner(64<<10, true, true, nil),
	})}}
}

// keepPartitioner chọn cách chia theo topic: topic được giữ thì theo Record.Partition, còn lại để
// other quyết.
type keepPartitioner struct {
	topic string
	other kgo.Partitioner
}

// ForTopic trả cách chia của một topic; franz-go gọi nó một lần cho mỗi topic.
func (k keepPartitioner) ForTopic(topic string) kgo.TopicPartitioner {
	if topic == k.topic {
		return kgo.ManualPartitioner().ForTopic(topic)
	}
	return k.other.ForTopic(topic)
}

// NewProducer tạo producer acks=all. Chưa kết nối ngay: broker không tới được thì
// lỗi hiện ở ProduceSync, để target tự báo chưa sẵn sàng thay vì không khởi động.
//
// Broker chưa biết topic thì bản ghi chờ, không lỗi: ngay sau khi tạo topic có broker chưa kịp biết
// nó (TD-22), và bỏ bản ghi ở đó là mất log đã nhận. Người gọi muốn thôi chờ thì huỷ ctx hoặc
// Close. Trong lúc chờ topic, franz-go chỉ canh ctx của bản ghi ĐẦU TIÊN đang chờ topic đó, và khi
// ctx ấy hết thì mọi bản ghi cùng chờ đều lỗi theo. Cái mất: tên topic gõ sai không còn thành lỗi
// mà thành chờ.
func NewProducer(cfg Config, opts ...ProducerOption) (*Producer, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	all := append(cfg.opts(),
		kgo.RequiredAcks(kgo.AllISRAcks()), // idempotent là mặc định của franz-go và cần acks=all
		// Mặc định bỏ bản ghi sau khoảng 1 giây không thấy topic; -1 là không bao giờ bỏ vì lý do đó.
		kgo.UnknownTopicRetries(-1),
		// Nén zstd (mặc định snappy đã làm broker chết, TD-25); linger 5 ms đủ gom lô mà không thêm độ trễ Ack đáng kể.
		kgo.ProducerBatchCompression(kgo.ZstdCompression()),
		kgo.ProducerLinger(5*time.Millisecond),
		// Trần của client bằng trần max.message.bytes của topic: bản ghi quá to hỏng ngay ở đây, với
		// lỗi của riêng nó. Mặc định của franz-go thấp hơn, khoảng 1.000.000 byte.
		kgo.ProducerBatchMaxBytes(MaxRecordBytes),
		// Kafka chậm thì Produce chặn người gọi ở trần này, thay vì bộ nhớ lớn mãi (INV-10). Mặc định
		// của franz-go không có trần byte.
		kgo.MaxBufferedBytes(bufferBytes),
		kgo.MaxBufferedRecords(bufferRecords),
	)
	for _, o := range opts {
		all = append(all, o.opts...) // franz-go áp tuỳ chọn theo thứ tự, nên cái đến sau thắng mặc định
	}
	cl, err := kgo.NewClient(all...)
	if err != nil {
		return nil, fmt.Errorf("create kafka producer: %w", err)
	}
	return &Producer{cl: cl, ready: cfg.Ready}, nil
}

// Produce gửi rec không chờ; done được gọi đúng một lần khi rec đã được đủ bản sao xác nhận
// (err nil) hoặc thất bại hẳn. Lỗi tạm thời (broker mất, thiếu ISR) được franz-go thử lại
// không giới hạn, nên Kafka dừng thì done chưa được gọi: người gọi tự giới hạn số bản ghi
// đang chờ (cửa nhận: hàng đợi theo nguồn), không đệm vô hạn. Bộ đệm chạm trần thì Produce
// chặn tới khi có chỗ hay ctx huỷ.
//
// ctx huỷ trước khi rec được gửi thì rec thất bại; muốn bản ghi đang chờ sống qua lúc tắt
// thì truyền context.WithoutCancel và dùng Flush có hạn.
//
// Config.Ready chưa đóng thì rec bị từ chối ngay với ErrNotVerified, không chờ: người gọi thường
// đưa ctx không huỷ được, nên chờ ở đây sẽ treo cả lúc tắt. Người dùng Produce phải tự chờ Await
// trước khi nhận việc, như ingest làm trước khi đọc socket.
func (p *Producer) Produce(ctx context.Context, rec *Record, done func(*Record, error)) {
	if !passable(p.ready) {
		done(rec, fmt.Errorf("produce %s: %w", rec.Topic, ErrNotVerified))
		return
	}
	rec.Context = nil // xem ProduceEach
	p.cl.Produce(ctx, rec, func(r *Record, err error) {
		if err != nil {
			err = produceError(r.Topic, err)
		}
		done(r, err)
	})
}

// TryProduce như Produce nhưng không đứng chờ chỗ trong bộ đệm: chạm trần thì done nhận
// ErrBufferFull, ở goroutine của producer, không cần đợi Kafka trả lời gì. Cửa HTTP gửi bằng hàm
// này: một handler đứng chờ trong producer thì quá hạn trả lời mà không ai cắt được.
//
// Không nhận ctx vì không có gì để chờ. Bản ghi đã vào bộ đệm thì được gửi cho tới khi Kafka trả
// lời; gắn nó vào ctx của một yêu cầu thì client bỏ đi có thể làm hỏng cả khối đang gom chung với
// bản ghi của người khác.
func (p *Producer) TryProduce(rec *Record, done func(*Record, error)) {
	if !passable(p.ready) {
		done(rec, fmt.Errorf("produce %s: %w", rec.Topic, ErrNotVerified))
		return
	}
	rec.Context = nil // xem ProduceEach
	p.cl.TryProduce(context.Background(), rec, func(r *Record, err error) {
		if err != nil {
			err = produceError(r.Topic, err)
		}
		done(r, err)
	})
}

// produceError gắn tên topic vào lỗi ghi, và đổi mã của Kafka mà người gọi cần rẽ nhánh thành lỗi
// của gói này. Lỗi gốc vẫn được bọc, để errclass xếp nhóm.
func produceError(topic string, err error) error {
	err = recreated(err)
	if errors.Is(err, kgo.ErrMaxBuffered) {
		err = fmt.Errorf("%w: %w", ErrBufferFull, err)
	}
	if errors.Is(err, kerr.MessageTooLarge) {
		err = fmt.Errorf("%w: %w", ErrTooLarge, err)
	}
	return fmt.Errorf("produce %s: %w", topic, err)
}

// Flush chờ mọi bản ghi đã Produce có kết quả, tới khi ctx hết hạn.
func (p *Producer) Flush(ctx context.Context) error {
	if err := p.cl.Flush(ctx); err != nil {
		return fmt.Errorf("flush producer: %w", err)
	}
	return nil
}

// ProduceEach ghi recs, chờ từng bản ghi có kết quả, và trả lỗi của từng bản theo đúng thứ tự đưa
// vào; nil là bản đó đã bền. Người gọi thử lại đúng những bản hỏng, không gửi lại bản đã bền. Mỗi
// Record chỉ xuất hiện một lần trong recs.
//
// ctx chặn việc chờ Config.Ready, chờ chỗ trong bộ đệm, và bản ghi chưa gửi. Bản đã gửi mà broker
// chưa trả lời thì KHÔNG huỷ được: producer idempotent không biết nó đã được ghi hay chưa, nên
// franz-go chờ tới khi biết. Kafka treo thì lời gọi này treo theo, quá cả hạn của ctx.
func (p *Producer) ProduceEach(ctx context.Context, recs ...*Record) []error {
	errs := make([]error, len(recs))
	if err := Await(ctx, p.ready); err != nil {
		for i, r := range recs {
			errs[i] = fmt.Errorf("produce %s: %w", r.Topic, err)
		}
		return errs
	}
	at := make(map[*Record]int, len(recs))
	for i, r := range recs {
		// franz-go ghi ctx của lần gửi đầu vào r.Context khi trường còn trống, rồi không bao giờ
		// thay. Gửi lại đúng Record đó sau khi ctx kia đã huỷ thì hỏng ngay, mãi mãi. Xoá đi để ctx
		// của lời gọi này là ctx duy nhất.
		r.Context = nil
		at[r] = i
	}
	for _, res := range p.cl.ProduceSync(ctx, recs...) { // kết quả về theo thứ tự xong, không theo thứ tự đưa vào
		if res.Err != nil {
			errs[at[res.Record]] = produceError(res.Record.Topic, res.Err)
		}
	}
	return errs
}

// ProduceSync là ProduceEach cho người gọi chỉ cần biết cả lô đã bền hay chưa: nil nghĩa là mọi bản
// đã bền. Có lỗi thì trả lỗi của bản đầu tiên hỏng, nêu topic; nhưng ErrTopicRecreated của bất kỳ
// bản nào được trả trước, để người gọi không thử lại mãi một lô không bao giờ ghi được.
func (p *Producer) ProduceSync(ctx context.Context, recs ...*Record) error {
	var first error
	for _, err := range p.ProduceEach(ctx, recs...) {
		if errors.Is(err, ErrTopicRecreated) {
			return err
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// Close đóng client. Bản ghi chưa được xác nhận bị huỷ, không được gửi nốt; người chỉ dùng
// ProduceSync không có bản ghi nào như vậy, vì ProduceSync đã chờ xác nhận.
func (p *Producer) Close() { p.cl.Close() }

// Position là vị trí đã xử lý xong của nhóm trên một partition: bản ghi kế tiếp phải đọc, kèm
// metadata mà người gọi muốn tìm lại sau khi khởi động lại (Event Sink: dải của lô sắp ghi).
type Position struct {
	Topic     string
	Partition int32
	Offset    int64
	Metadata  string
}

// Processed trả vị trí cần commit sau khi đã xử lý xong mọi bản ghi trong recs: mỗi partition một vị trí, là offset
// sau bản ghi cao nhất, kèm metadata là giờ của bản ghi đó (mili giây Unix, dạng chữ thập phân). Đưa cho
// CommitPositions thay vì Commit khi lần đọc sau cần biết phần chưa đọc bắt đầu từ lúc nào: Kafka xoá mất nó thì
// giờ này là đầu của khoảng hở (LLD 12 mục 3.9). Thứ tự của kết quả theo lần đầu mỗi partition xuất hiện.
func Processed(recs []*Record) []Position {
	at := map[topicPartition]int{} // chỗ của partition trong out
	var out []Position
	for _, r := range recs {
		key := topicPartition{r.Topic, r.Partition}
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			out = append(out, Position{Topic: r.Topic, Partition: r.Partition})
		}
		if r.Offset >= out[i].Offset {
			out[i].Offset = r.Offset + 1
			out[i].Metadata = strconv.FormatInt(r.Timestamp.UnixMilli(), 10)
		}
	}
	return out
}

type topicPartition struct {
	topic     string
	partition int32
}

// Consumer đọc theo nhóm, commit tay.
type Consumer struct {
	cl       *kgo.Client
	ready    <-chan struct{} // Config.Ready
	group    string
	instance string // Config.InstanceID, để lỗi trùng tên nêu được tên

	// mu bảo vệ committed và topicIDs: franz-go ghi committed từ goroutine quản lý nhóm khi được
	// giao partition, còn topicIDs được ghi trong Poll và có thể được đọc từ goroutine khác.
	mu        sync.Mutex
	committed map[topicPartition]Position
	// expect là chỗ client chờ đọc tiếp của mỗi partition, để thấy đoạn Kafka đã xoá; lost gom các đoạn chờ TakeLost.
	expect map[topicPartition]Position
	lost   []Lost
	// topicIDs là mã của từng topic, lấy từ chính câu trả lời fetch mang bản ghi của topic đó.
	topicIDs map[string][16]byte
}

// ErrNoTopicID là lỗi Poll khi broker trả bản ghi mà không kèm mã topic (mã toàn số 0). Không có
// mã thì một dòng trong kho không chỉ ngược được về bản ghi của nó, và không phân biệt được topic
// bị tạo lại. Kafka từ 3.1 luôn gửi mã.
var ErrNoTopicID = errors.New("kafka fetch carries no topic id, brokers 3.1 or newer are required")

// ErrTopicRecreated là lỗi đọc, ghi, commit hay của Guard khi một topic đang dùng không còn: thường
// là đã bị xoá rồi tạo lại cùng tên, và offset, mã topic cũ không còn nghĩa gì. errclass xếp nó vào
// Bug, nên mọi vòng thử lại dừng ngay và tiến trình thoát.
var ErrTopicRecreated = errors.New("kafka topic was deleted or recreated")

// recreated đổi UNKNOWN_TOPIC_ID thành ErrTopicRecreated; lỗi khác giữ nguyên. Bọc cả lỗi gốc:
// errclass lấy nhóm nặng nhất của hai lỗi (Bug nặng hơn Transient của kerr) nên không vòng nào thử
// lại.
func recreated(err error) error {
	if errors.Is(err, kerr.UnknownTopicID) {
		return fmt.Errorf("%w: %w", ErrTopicRecreated, err)
	}
	return err
}

// Unusable báo lỗi của Poll mà đọc tiếp là sai: người gọi phải dừng, không commit. Các lỗi fetch
// khác của Poll thì franz-go tự thử lại.
func Unusable(err error) bool {
	return errors.Is(err, ErrNoTopicID) || errors.Is(err, ErrTopicRecreated) || errors.Is(err, ErrDuplicateInstance)
}

// named đổi FENCED_INSTANCE_ID thành ErrDuplicateInstance kèm tên bị trùng; lỗi khác giữ nguyên.
func (c *Consumer) named(err error) error {
	if errors.Is(err, kerr.FencedInstanceID) {
		return fmt.Errorf("%w: instance %q in group %q: %w", ErrDuplicateInstance, c.instance, c.group, err)
	}
	return err
}

// NewConsumer tạo consumer trong group, đọc topics từ đầu khi nhóm chưa có offset.
func NewConsumer(cfg Config, group string, topics ...string) (*Consumer, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	c := &Consumer{
		ready: cfg.Ready, group: group, instance: cfg.InstanceID,
		committed: map[topicPartition]Position{}, expect: map[topicPartition]Position{}, topicIDs: map[string][16]byte{},
	}
	opts := append(cfg.opts(),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topics...),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.BlockRebalanceOnPoll(),
		kgo.OnOffsetsFetched(c.onOffsetsFetched),
	)
	if cfg.InstanceID != "" {
		opts = append(opts, kgo.InstanceID(cfg.InstanceID))
	}
	if cfg.PartitionFetch > 0 {
		opts = append(opts, kgo.FetchMaxPartitionBytes(cfg.PartitionFetch))
	}
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("create kafka consumer for group %s: %w", group, err)
	}
	c.cl = cl
	return c, nil
}

// onOffsetsFetched nhớ vị trí và metadata của các partition vừa được giao. franz-go gọi nó trước
// khi đọc bản ghi đầu tiên của chúng, nên lúc Poll trả bản ghi thì Committed đã có câu trả lời.
func (c *Consumer) onOffsetsFetched(_ context.Context, _ *kgo.Client, resp *kmsg.OffsetFetchResponse) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range resp.Groups {
		for _, t := range g.Topics {
			for _, p := range t.Partitions {
				tp := topicPartition{t.Topic, p.Partition}
				if p.ErrorCode != 0 || p.Offset < 0 { // -1: nhóm chưa commit partition này
					delete(c.committed, tp)
					delete(c.expect, tp)
					continue
				}
				pos := Position{Topic: t.Topic, Partition: p.Partition, Offset: p.Offset}
				if p.Metadata != nil {
					pos.Metadata = *p.Metadata
				}
				c.committed[tp] = pos
				c.expect[tp] = pos
			}
		}
	}
	return nil
}

// Poll trả lô bản ghi kế tiếp, chặn tới khi có bản ghi hoặc ctx hết hạn. Sau Poll, rebalance
// bị chặn tới khi người gọi Commit hoặc AllowRebalance; người gọi phải gọi một trong hai
// trước Poll kế tiếp, nếu không nhóm không chia lại partition được.
//
// Lỗi fetch của một partition không bỏ bản ghi đã đọc được của partition khác: recs và err
// có thể cùng khác rỗng. Người gọi xử lý recs như thường, rồi mới xét err. Bỏ recs là mất
// dữ liệu, vì client đã đẩy vị trí đọc qua chúng và Commit lô sau sẽ nhảy qua (F-04).
// Ngoại lệ là lỗi mà Unusable trả true: khi đó recs rỗng và người gọi phải dừng.
// Khi ctx hết hạn, Poll trả nil và lỗi của ctx.
//
// Config.Ready chưa đóng thì Poll chờ, không trả bản ghi nào. franz-go có thể đã kéo sẵn bản ghi
// vào bộ đệm của nó ở nền; chúng chưa tới tay người gọi và chưa offset nào được commit.
func (c *Consumer) Poll(ctx context.Context) ([]*Record, error) {
	if err := Await(ctx, c.ready); err != nil {
		return nil, err
	}
	fetches := c.cl.PollFetches(ctx)
	if err := ctx.Err(); err != nil {
		c.cl.AllowRebalance()
		return nil, err
	}
	return c.split(fetches)
}

// PollMax như Poll nhưng trả nhiều nhất n bản ghi; phần còn lại nằm trong bộ đệm của client cho lần sau. Cho người
// gọi mà một bản ghi sinh ra nhiều việc (matcher thử mọi luật trên mọi bản ghi), để một lần đọc không giữ rebalance
// quá lâu và bộ nhớ của một lô có trần. Phần còn trong bộ đệm chưa tới tay ai nên partition bị thu hồi thì franz-go
// bỏ nó đi, không mất gì.
func (c *Consumer) PollMax(ctx context.Context, n int) ([]*Record, error) {
	if err := Await(ctx, c.ready); err != nil {
		return nil, err
	}
	fetches := c.cl.PollRecords(ctx, n)
	if err := ctx.Err(); err != nil {
		c.cl.AllowRebalance()
		return nil, err
	}
	return c.split(fetches)
}

// PollHeld như Poll, cho người gọi gom một lô qua nhiều lần đọc: ctx hết hạn chỉ nghĩa là chưa có
// bản ghi mới, trả rỗng không lỗi, và rebalance vẫn bị giữ vì người gọi còn bản ghi chưa xử lý.
// Gọi được nhiều lần liên tiếp; kết thúc lô bằng AllowRebalance. Config.Ready chưa đóng cũng là
// chưa có bản ghi mới.
func (c *Consumer) PollHeld(ctx context.Context) ([]*Record, error) {
	if Await(ctx, c.ready) != nil {
		return nil, nil
	}
	fetches := c.cl.PollFetches(ctx)
	if ctx.Err() != nil && fetches.NumRecords() == 0 {
		return nil, nil
	}
	return c.split(fetches)
}

// split tách bản ghi đọc được khỏi lỗi fetch của từng partition, và nhớ mã topic của bản ghi.
// Mã topic sai thì bỏ cả lần đọc: Unusable(err) và người gọi dừng mà chưa commit gì.
func (c *Consumer) split(fetches kgo.Fetches) ([]*Record, error) {
	var errs []error
	fetches.EachError(func(topic string, partition int32, err error) {
		errs = append(errs, fmt.Errorf("fetch %s[%d]: %w", topic, partition, c.named(recreated(err))))
	})
	if err := c.remember(fetches); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); Unusable(err) {
		return nil, err
	}
	c.noteOffsets(fetches)
	return fetches.Records(), errors.Join(errs...)
}

// remember ghi mã của mọi topic có bản ghi trong fetches. Duyệt từng câu trả lời chứ không dùng
// EachTopic: EachTopic gộp các câu trả lời rồi giữ một mã bất kỳ, nên hai broker trả hai mã khác
// nhau sẽ không bị thấy. Trả ErrNoTopicID hay ErrTopicRecreated, và không đổi mã đã nhớ.
func (c *Consumer) remember(fetches kgo.Fetches) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, f := range fetches {
		for _, t := range f.Topics {
			if !hasRecords(t) {
				continue // lỗi fetch và câu trả lời rỗng không nói gì về bản ghi nào
			}
			if t.TopicID == ([16]byte{}) {
				return fmt.Errorf("topic %s: %w", t.Topic, ErrNoTopicID)
			}
			if old, ok := c.topicIDs[t.Topic]; ok && old != t.TopicID {
				return fmt.Errorf("topic %s: %w", t.Topic, ErrTopicRecreated)
			}
			c.topicIDs[t.Topic] = t.TopicID
		}
	}
	return nil
}

// hasRecords báo t có mang bản ghi nào không.
func hasRecords(t kgo.FetchTopic) bool {
	return slices.ContainsFunc(t.Partitions, func(p kgo.FetchPartition) bool { return len(p.Records) > 0 })
}

// TopicID trả mã của topic đang đọc; ok = false khi consumer chưa đọc được bản ghi nào của nó. Mã
// không đổi trong đời consumer: fetch mang mã khác thì Poll trả ErrTopicRecreated.
func (c *Consumer) TopicID(topic string) (id [16]byte, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok = c.topicIDs[topic]
	return id, ok
}

// Commit ghi offset sau bản ghi cao nhất của mỗi partition trong recs, rồi cho phép rebalance.
// Chỉ gọi sau khi mọi bản ghi tới đó đã xử lý xong (đã ghi kho, đã produce tiếp).
func (c *Consumer) Commit(ctx context.Context, recs ...*Record) error {
	defer c.cl.AllowRebalance()
	if err := c.cl.CommitRecords(ctx, recs...); err != nil {
		// Có lỗi nghĩa là recs không rỗng: lô rỗng thì CommitRecords không gửi gì và trả nil.
		return fmt.Errorf("commit offsets of %s: %w", recs[0].Topic, c.named(recreated(err)))
	}
	return nil
}

// CommitPositions ghi vị trí kèm metadata cho nhiều partition trong một yêu cầu. Khác Commit, nó
// không cho phép rebalance: người gọi còn giữ lô. Offset được ghi đúng như đưa vào, kể cả khi
// không tiến. Trả ErrFenced khi nhóm đã loại thành viên này.
func (c *Consumer) CommitPositions(ctx context.Context, positions []Position) error {
	if len(positions) == 0 {
		return nil
	}
	offsets := map[string]map[int32]kgo.EpochOffset{}
	meta := make(map[topicPartition]string, len(positions))
	for _, p := range positions {
		if offsets[p.Topic] == nil {
			offsets[p.Topic] = map[int32]kgo.EpochOffset{}
		}
		offsets[p.Topic][p.Partition] = kgo.EpochOffset{Epoch: -1, Offset: p.Offset}
		meta[topicPartition{p.Topic, p.Partition}] = p.Metadata
	}
	// Mặc định franz-go điền member ID vào metadata; phải thay cho mọi partition, kể cả bằng chuỗi
	// rỗng, để khai báo cũ thật sự bị xoá.
	ctx = kgo.PreCommitFnContext(ctx, func(req *kmsg.OffsetCommitRequest) error {
		for i := range req.Topics {
			t := &req.Topics[i]
			for j := range t.Partitions {
				m := meta[topicPartition{t.Topic, t.Partitions[j].Partition}]
				t.Partitions[j].Metadata = &m
			}
		}
		return nil
	})
	var errs []error
	c.cl.CommitOffsetsSync(ctx, offsets, func(_ *kgo.Client, _ *kmsg.OffsetCommitRequest, resp *kmsg.OffsetCommitResponse, err error) {
		if err != nil {
			errs = append(errs, err)
			return
		}
		for _, t := range resp.Topics {
			for _, p := range t.Partitions {
				if err := kerr.ErrorForCode(p.ErrorCode); err != nil {
					errs = append(errs, fmt.Errorf("%s[%d]: %w", t.Topic, p.Partition, recreated(err)))
				}
			}
		}
	})
	if err := errors.Join(errs...); err != nil {
		if errors.Is(err, kerr.FencedInstanceID) {
			return fmt.Errorf("commit positions: %w", c.named(err)) // không phải ErrFenced: đừng vào lại
		}
		if fenced(err) {
			return fmt.Errorf("commit positions: %w: %w", ErrFenced, err)
		}
		return fmt.Errorf("commit positions: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range positions {
		c.committed[topicPartition{p.Topic, p.Partition}] = p
	}
	return nil
}

// fenced nhận ra các mã mà broker trả cho thành viên không còn thuộc lượt chia hiện tại.
// REBALANCE_IN_PROGRESS nằm ở đây vì nhóm đã sang lượt mới mà thành viên này chưa vào.
func fenced(err error) bool {
	for _, k := range []error{
		kerr.IllegalGeneration, kerr.UnknownMemberID, kerr.RebalanceInProgress,
		kerr.FencedMemberEpoch, kerr.StaleMemberEpoch,
	} {
		if errors.Is(err, k) {
			return true
		}
	}
	return false
}

// Committed trả vị trí đã commit gần nhất của một partition mà consumer này biết: lấy từ nhóm lúc
// được giao partition, rồi cập nhật sau mỗi CommitPositions. ok = false khi nhóm chưa commit
// partition đó lần nào.
func (c *Consumer) Committed(topic string, partition int32) (pos Position, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pos, ok = c.committed[topicPartition{topic, partition}]
	return pos, ok
}

// AllowRebalance cho phép rebalance khi người gọi bỏ lô mà không commit (ví dụ lỗi tạm thời
// sẽ đọc lại).
func (c *Consumer) AllowRebalance() { c.cl.AllowRebalance() }

// Close rời nhóm trong hạn của ctx rồi đóng client. Offset chưa Commit không được ghi.
// Rời nhóm là một lần rebalance, nên phải gỡ chặn trước: nếu không, Close sau một Poll
// chưa Commit treo mãi (test integration bắt được). ctx hết hạn thì bỏ việc rời nhóm cho
// sạch; broker tự loại thành viên sau session timeout. Close nằm trong hạn tắt êm.
func (c *Consumer) Close(ctx context.Context) {
	c.cl.AllowRebalance()
	_ = c.cl.LeaveGroupContext(ctx) // lỗi duy nhất là ctx hết hạn: rời nhóm không sạch, không mất dữ liệu
	c.cl.Close()
}
