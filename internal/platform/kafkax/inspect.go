package kafkax

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Inspector hỏi Kafka về mã topic, offset đầu, offset cuối, offset nhóm đã chốt, và cỡ của topic trên
// đĩa. Nó không đọc bản ghi và không vào nhóm nào, nên hỏi lúc nào cũng không làm nhóm chia lại
// partition. Đây là chỗ duy nhất hỏi những con số đó: số đo tồn đọng, đối soát và phép đo hàng đợi cùng
// dùng, để ba nơi không hiểu "đã đọc tới đâu" theo ba cách. Dùng chung giữa nhiều goroutine được.
type Inspector struct {
	cl  *kgo.Client
	adm *kadm.Client
}

// NewInspector tạo Inspector với client riêng. Chưa kết nối gì, nên Kafka chết không làm hàm này
// lỗi; lỗi hiện ở lần hỏi. Không chờ Config.Ready: hỏi offset không đụng vào bản ghi nào, và số đo
// phải có cả khi topic chưa kiểm xong. Người gọi phải Close.
func NewInspector(cfg Config) (*Inspector, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	cl, err := kgo.NewClient(cfg.opts()...)
	if err != nil {
		return nil, fmt.Errorf("create kafka inspector: %w", err)
	}
	return &Inspector{cl: cl, adm: kadm.NewClient(cl)}, nil
}

// Close đóng kết nối. Lần hỏi đang dở nhận lỗi.
func (i *Inspector) Close() { i.cl.Close() }

// Bounds là phần của một topic mà Kafka đang giữ, theo partition.
type Bounds struct {
	// TopicID là mã Kafka cấp cho topic; topic bị xoá rồi tạo lại thì mã khác, và offset cũ hết nghĩa.
	TopicID [16]byte
	// Start là offset nhỏ nhất Kafka còn giữ. End là offset ngay sau bản ghi cuối cùng đã đủ bản sao, tức
	// chỗ xa nhất mà một nhóm đọc tới được.
	Start, End map[int32]int64
	// Since là offset đầu tiên có giờ Kafka từ mốc đã hỏi trở đi; không có bản ghi nào mới như vậy thì
	// bằng End. nil khi không hỏi mốc nào.
	Since map[int32]int64
}

// Bounds hỏi biên của topic, và chỗ bắt đầu của phần mới từ since; since zero thì không hỏi phần đó.
// Partition nào không hỏi được thì vắng trong mọi map và góp một lỗi, nên kết quả và lỗi có thể cùng
// khác rỗng: số đo dùng phần có được, còn đối soát phải bỏ cả lượt. Một broker từ chối kết nối thì mất
// đúng các partition nó dẫn đầu. Chặn tới khi mọi broker trả lời hoặc ctx hết hạn.
func (i *Inspector) Bounds(ctx context.Context, topic string, since time.Time) (Bounds, error) {
	t, err := i.detail(ctx, topic)
	if err != nil {
		return Bounds{}, err
	}
	if t.ID == (kadm.TopicID{}) {
		return Bounds{}, fmt.Errorf("topic %s: %w", topic, ErrNoTopicID)
	}
	// Hỏi đầu trước, cuối sau: ngược lại thì một topic đang bị xoá nhanh có thể cho đầu lớn hơn cuối.
	starts, startErr := i.adm.ListStartOffsets(ctx, topic)
	if unusable(startErr) {
		return Bounds{}, fmt.Errorf("list start offsets of topic %s: %w", topic, startErr)
	}
	b := Bounds{TopicID: [16]byte(t.ID), Start: map[int32]int64{}, End: map[int32]int64{}}
	var recent kadm.ListedOffsets
	var recentErr error
	if !since.IsZero() {
		if recent, recentErr = i.adm.ListOffsetsAfterMilli(ctx, since.UnixMilli(), topic); unusable(recentErr) {
			return Bounds{}, fmt.Errorf("list offsets of topic %s by time: %w", topic, recentErr)
		}
		b.Since = map[int32]int64{}
	}
	ends, endErr := i.adm.ListEndOffsets(ctx, topic)
	if unusable(endErr) {
		return Bounds{}, fmt.Errorf("list end offsets of topic %s: %w", topic, endErr)
	}
	errs := []error{startErr, recentErr, endErr} // lỗi của từng broker; nil thì Join bỏ qua
	for p := range t.Partitions {
		start, sok := starts.Lookup(topic, p)
		end, eok := ends.Lookup(topic, p)
		first, fok := recent.Lookup(topic, p)
		err := errors.Join(start.Err, end.Err, first.Err)
		// Hỏi theo giờ mà ra -1 là thư viện hỏi được nửa đầu (không bản ghi nào mới như vậy), còn nửa sau
		// (vậy offset cuối là mấy) thì hỏng.
		if err != nil || !sok || !eok || fok != (b.Since != nil) || first.Offset < 0 {
			errs = append(errs, fmt.Errorf("list offsets of %s[%d]: %w", topic, p, cmp.Or(err, errNoAnswer)))
			continue
		}
		b.Start[p], b.End[p] = start.Offset, end.Offset
		if b.Since != nil {
			b.Since[p] = first.Offset
		}
	}
	return b, errors.Join(errs...)
}

// errNoAnswer là lỗi khi broker trả lời mà bỏ sót một partition nó vừa kể trong metadata.
var errNoAnswer = errors.New("broker returned no answer for the partition")

// unusable báo err làm cả câu trả lời bỏ đi. ShardErrors là lỗi của vài broker, mà câu trả lời của các
// broker còn lại vẫn đúng.
func unusable(err error) bool {
	some, ok := errors.AsType[*kadm.ShardErrors](err)
	return err != nil && (!ok || some.AllFailed)
}

// detail hỏi metadata của topic: mã của nó, và leader của từng partition. Topic không có là lỗi, để
// người gọi không nhầm "không có topic" với "topic rỗng".
func (i *Inspector) detail(ctx context.Context, topic string) (kadm.TopicDetail, error) {
	meta, err := i.adm.Metadata(ctx, topic)
	if err != nil {
		return kadm.TopicDetail{}, fmt.Errorf("read metadata of topic %s: %w", topic, err)
	}
	t := meta.Topics[topic] // broker không nhắc tới topic thì là zero, và không có partition nào
	if t.Err != nil {
		return kadm.TopicDetail{}, fmt.Errorf("read metadata of topic %s: %w", topic, t.Err)
	}
	if len(t.Partitions) == 0 {
		return kadm.TopicDetail{}, fmt.Errorf("read metadata of topic %s: broker returned no partition", topic)
	}
	return t, nil
}

// Sizes là chỗ một topic đang chiếm trên đĩa của Kafka.
type Sizes struct {
	// Bytes là cỡ mọi đoạn của từng partition, sau nén, ở broker đang là leader của nó. Chỉ lấy bản của
	// leader: mỗi bản sao tự xoá đoạn cũ vào lúc riêng, nên trộn các bản thì cỡ nhảy lên xuống mà không
	// ai ghi gì.
	Bytes map[int32]int64
	// Leader là broker mà Bytes được lấy từ đó. Nó đổi thì hiệu của hai cỡ không còn là phần vừa ghi.
	Leader map[int32]int32
	// Usable là chỗ còn trống, byte, của ổ ít chỗ nhất trong các ổ đang giữ topic; -1 khi không broker
	// nào nói.
	Usable int64
}

// Sizes hỏi mọi broker về cỡ của topic và chỗ trống của ổ (DescribeLogDirs). Như Bounds: partition nào
// không hỏi được thì vắng mặt và góp một lỗi, nên kết quả và lỗi có thể cùng khác rỗng. Broker chết mà
// không giữ leader nào thì không phải lỗi. Tài khoản thiếu quyền Describe trên cụm thì mọi partition vắng
// mặt và có lỗi, dù broker cũ chỉ trả danh sách rỗng mà không nói vì sao: không bao giờ thành "topic không
// có byte nào". Chặn tới khi mọi broker trả lời hoặc ctx hết hạn.
func (i *Inspector) Sizes(ctx context.Context, topic string) (Sizes, error) {
	t, err := i.detail(ctx, topic)
	if err != nil {
		return Sizes{}, err
	}
	var all kadm.TopicsSet
	for p := range t.Partitions {
		all.Add(topic, p)
	}
	dirs, failed := i.adm.DescribeAllLogDirs(ctx, all)
	s := Sizes{Bytes: map[int32]int64{}, Leader: map[int32]int32{}, Usable: -1}
	var errs []error
	for p, d := range t.Partitions {
		at, ok := dirs[d.Leader].LookupPartition(topic, p)
		if !ok {
			errs = append(errs, fmt.Errorf("read size of %s[%d] on broker %d: %w", topic, p, d.Leader, cmp.Or(failed, errNoAnswer)))
			continue
		}
		s.Bytes[p], s.Leader[p] = at.Size, d.Leader
	}
	dirs.Each(func(d kadm.DescribedLogDir) {
		if d.Err == nil && len(d.Topics) > 0 && d.UsableBytes >= 0 && (s.Usable < 0 || d.UsableBytes < s.Usable) {
			s.Usable = d.UsableBytes
		}
	})
	return s, errors.Join(errs...)
}

// RetentionBytes hỏi retention.bytes đang có hiệu lực của topic: Kafka giữ ít nhất chừng đó byte ở mỗi
// partition rồi mới xoá đoạn cũ nhất. Hỏi thay vì tính từ tải thiết kế, vì người vận hành được phép đặt
// lớn hơn (TopicAdmin giữ nguyên số đó). -1 là không giới hạn. Chặn như Bounds.
func (i *Inspector) RetentionBytes(ctx context.Context, topic string) (int64, error) {
	states, err := describeTopics(ctx, i.adm, []string{topic})
	if err != nil {
		return 0, err
	}
	raw := states[topic].configs[cfgRetentionBytes] // topic không có thì ra chuỗi rỗng, và là lỗi
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("read %s of topic %s: %w", cfgRetentionBytes, topic, err)
	}
	return n, nil
}

// Oldest trả giờ Kafka của bản ghi cũ nhất còn giữ ở mỗi partition; partition rỗng thì vắng mặt. Kafka
// không trả giờ khi hỏi thẳng offset đầu, nhưng trả khi hỏi "bản ghi đầu tiên từ giờ X trở đi", nên hỏi
// với X là năm 1970. Chặn như Bounds.
func (i *Inspector) Oldest(ctx context.Context, topic string) (map[int32]time.Time, error) {
	listed, err := i.adm.ListOffsetsAfterMilli(ctx, 0, topic)
	if err != nil {
		return nil, fmt.Errorf("list oldest records of topic %s: %w", topic, err)
	}
	out := map[int32]time.Time{}
	for p, o := range listed[topic] {
		if o.Err != nil {
			return nil, fmt.Errorf("list oldest records of %s[%d]: %w", topic, p, o.Err)
		}
		if o.Timestamp >= 0 {
			out[p] = time.UnixMilli(o.Timestamp)
		}
	}
	return out, nil
}

// Committed trả offset mà group đã chốt ở từng partition của topic: mọi bản ghi dưới số đó đã được
// nhóm xử lý xong. Partition nhóm chưa chốt lần nào thì vắng mặt, khác hẳn với "đã chốt ở 0"; nhóm
// chưa từng tồn tại cho map rỗng, không lỗi. Khác Consumer.Committed: hỏi broker, nên thấy cả nhóm
// của tiến trình khác. Chặn tới khi Kafka trả lời hoặc ctx hết hạn.
func (i *Inspector) Committed(ctx context.Context, group, topic string) (map[int32]int64, error) {
	resp, err := i.adm.FetchOffsets(ctx, group)
	if err != nil {
		return nil, fmt.Errorf("fetch offsets of group %s: %w", group, err)
	}
	out := map[int32]int64{}
	for p, o := range resp[topic] {
		if o.Err != nil {
			return nil, fmt.Errorf("fetch offsets of group %s for %s[%d]: %w", group, topic, p, o.Err)
		}
		if o.At >= 0 {
			out[p] = o.At
		}
	}
	return out, nil
}
