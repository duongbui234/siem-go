package kafkax

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Tên các mục cấu hình topic của Kafka mà siem-go quản.
const (
	cfgCleanup        = "cleanup.policy"
	cfgFlush          = "flush.messages"
	cfgMaxMessage     = "max.message.bytes"
	cfgMinInSync      = "min.insync.replicas"
	cfgRetentionBytes = "retention.bytes"
	cfgRetentionMs    = "retention.ms"
	cfgSegmentBytes   = "segment.bytes"
	cfgUnclean        = "unclean.leader.election.enable"
)

// describeRetry là nhịp hỏi lại khi một broker chưa biết topic mà broker khác đã biết (TD-22).
const describeRetry = 200 * time.Millisecond

// topicState là những gì Kafka đang có về một topic.
type topicState struct {
	// id là mã Kafka cấp cho topic; toàn số 0 khi broker quá cũ để trả.
	id         [16]byte
	partitions int
	// replicas là số bản sao ít nhất trong các partition của topic.
	replicas int
	// configs là giá trị đang có hiệu lực, kể cả mặc định của broker.
	configs map[string]string
}

// TopicChange là việc phải làm với một topic để nó đúng spec.
type TopicChange struct {
	Spec TopicSpec
	// Create: topic chưa có, tạo kèm Set.
	Create bool
	// Set là cấu hình phải đặt: mọi mục khi tạo mới, chỉ mục lệch khi topic đã có.
	Set map[string]string
	// Was là giá trị đang có của các mục trong Set; rỗng khi tạo mới.
	Was map[string]string
	// Kept là các mục đang mạnh hơn spec nên được giữ nguyên, kèm cả hai số.
	Kept []string
}

// String trả một dòng mô tả việc làm với topic, cho đầu ra của siemctl.
func (c TopicChange) String() string {
	var parts []string
	switch {
	case c.Create:
		limit := "with no time limit"
		if c.Spec.Retention != Forever {
			limit = "at most " + c.Spec.Retention.String()
		}
		parts = append(parts, fmt.Sprint("created with ", c.Spec.Partitions, " partitions, replication ", c.Spec.Replicas,
			", keeping ", c.Spec.RetentionBytes, " bytes per partition, ", limit))
	case len(c.Set) == 0:
		parts = append(parts, "unchanged")
	default:
		for _, k := range slices.Sorted(maps.Keys(c.Set)) {
			parts = append(parts, "set "+k+"="+c.Set[k]+" (was "+c.Was[k]+")")
		}
	}
	for _, k := range c.Kept {
		parts = append(parts, "kept "+k)
	}
	return "kafka topic " + c.Spec.Name + ": " + strings.Join(parts, "; ")
}

// configs trả mọi mục cấu hình mà spec đòi. flush.messages chỉ quản ở kiểu một máy: kiểu khác để
// nguyên giá trị đang có.
func (s TopicSpec) configs() map[string]string {
	m := map[string]string{
		cfgCleanup:        "delete", // compact thì trần dung lượng và thời gian không còn nghĩa
		cfgMaxMessage:     strconv.Itoa(MaxRecordBytes),
		cfgMinInSync:      strconv.Itoa(s.MinInSync),
		cfgRetentionBytes: strconv.FormatInt(s.RetentionBytes, 10),
		cfgRetentionMs:    strconv.FormatInt(s.Retention.Milliseconds(), 10),
		cfgSegmentBytes:   strconv.FormatInt(s.SegmentBytes, 10),
		cfgUnclean:        "false", // bầu leader chưa đồng bộ là mất bản ghi đã báo bền
	}
	if s.FlushEach {
		m[cfgFlush] = "1"
	}
	return m
}

// stronger báo giá trị have của mục key mạnh hơn want, nên không được hạ xuống: giữ lâu hơn hay
// nhiều hơn, hoặc đòi nhiều bản sao đồng bộ hơn mà topic vẫn ghi được. -1 ở hai mục giữ là không giới hạn,
// tức lớn hơn mọi số chứ không phải nhỏ hơn: xét nó riêng ở cả hai phía, không so như một con số.
func stronger(key, have, want string, replicas int) bool {
	h, herr := strconv.ParseInt(have, 10, 64)
	w, werr := strconv.ParseInt(want, 10, 64)
	if herr != nil || werr != nil {
		return false
	}
	switch key {
	case cfgRetentionBytes, cfgRetentionMs:
		return h == -1 || (w != -1 && h > w)
	case cfgMinInSync:
		return h > w && h <= int64(replicas)
	default:
		return false
	}
}

// planTopic quyết định việc phải làm với topic spec khi Kafka đang có have (nil: chưa có). Hàm
// thuần, nên mọi nhánh kiểm được không cần Kafka. Lỗi khi lệch ở chỗ không tự sửa: số partition
// (đổi là đổi chỗ của khoá, ADR-0021) và số bản sao (phải chuyển dữ liệu bằng công cụ của Kafka).
func planTopic(spec TopicSpec, have *topicState) (TopicChange, error) {
	change := TopicChange{Spec: spec, Set: spec.configs(), Was: map[string]string{}}
	if have == nil {
		change.Create = true
		return change, nil
	}
	var errs []error
	if have.partitions != int(spec.Partitions) {
		errs = append(errs, fmt.Errorf("kafka topic %s: has %d partitions, need %d; the partition count is never changed here",
			spec.Name, have.partitions, spec.Partitions))
	}
	if have.replicas < int(spec.Replicas) {
		errs = append(errs, fmt.Errorf("kafka topic %s: replication factor is %d, need %d; reassign the partitions with Kafka's own tools",
			spec.Name, have.replicas, spec.Replicas))
	}
	if len(errs) > 0 {
		return TopicChange{}, errors.Join(errs...)
	}
	for _, k := range slices.Sorted(maps.Keys(change.Set)) {
		now, want := have.configs[k], change.Set[k]
		switch {
		case now == want:
			delete(change.Set, k)
		case stronger(k, now, want, have.replicas):
			delete(change.Set, k)
			change.Kept = append(change.Kept, k+"="+now+", computed "+want)
		default:
			change.Was[k] = now
		}
	}
	return change, nil
}

// TopicAdmin tạo và chỉnh topic bằng quyền của người cài; siemctl dùng.
type TopicAdmin struct {
	cl  *kgo.Client
	adm *kadm.Client
}

// NewTopicAdmin tạo TopicAdmin. Chưa kết nối gì; người gọi phải Close.
func NewTopicAdmin(cfg Config) (*TopicAdmin, error) {
	if len(cfg.Brokers) == 0 {
		return nil, ErrNoBrokers
	}
	cl, err := kgo.NewClient(cfg.opts()...)
	if err != nil {
		return nil, fmt.Errorf("create kafka admin: %w", err)
	}
	return &TopicAdmin{cl: cl, adm: kadm.NewClient(cl)}, nil
}

// Close đóng kết nối.
func (a *TopicAdmin) Close() { a.cl.Close() }

// Plan đọc các topic của specs trên Kafka và trả việc phải làm với từng topic, cùng thứ tự. Không
// sửa gì. Lỗi nêu mọi topic lệch ở chỗ không tự sửa được, để người vận hành thấy hết một lượt.
// Chặn tới khi Kafka trả lời hoặc ctx hết hạn.
func (a *TopicAdmin) Plan(ctx context.Context, specs []TopicSpec) ([]TopicChange, error) {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.Name
	}
	states, err := describeTopics(ctx, a.adm, names)
	if err != nil {
		return nil, err
	}
	changes := make([]TopicChange, len(specs))
	var errs []error
	for i, s := range specs {
		var have *topicState
		if st, ok := states[s.Name]; ok {
			have = &st
		}
		changes[i], err = planTopic(s, have)
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return changes, nil
}

// Apply làm các việc Plan trả về. Dở giữa chừng thì chạy lại Plan và Apply là xong: mỗi bước chỉ
// đưa topic về đúng spec. Topic tưởng chưa có mà tạo ra đã có (broker trả lời Plan chưa kịp biết)
// thì được so lại và chỉnh; phần tử tương ứng của changes được thay bằng việc đã làm thật.
func (a *TopicAdmin) Apply(ctx context.Context, changes []TopicChange) error {
	for i, c := range changes {
		if !c.Create {
			if err := a.alter(ctx, c); err != nil {
				return err
			}
			continue
		}
		configs := make(map[string]*string, len(c.Set))
		for k, v := range c.Set {
			configs[k] = &v
		}
		resp, err := a.adm.CreateTopics(ctx, c.Spec.Partitions, c.Spec.Replicas, configs, c.Spec.Name)
		if err == nil {
			err = resp[c.Spec.Name].Err
		}
		switch {
		case errors.Is(err, kerr.TopicAlreadyExists):
			if changes[i], err = a.reconcile(ctx, c.Spec); err != nil {
				return err
			}
		case err != nil:
			return fmt.Errorf("create kafka topic %s: %w %s", c.Spec.Name, err, resp[c.Spec.Name].ErrMessage)
		}
	}
	return nil
}

// reconcile chờ tới khi thấy được topic vừa biết là đã có, rồi đưa nó về đúng spec.
func (a *TopicAdmin) reconcile(ctx context.Context, spec TopicSpec) (TopicChange, error) {
	for {
		states, err := describeTopics(ctx, a.adm, []string{spec.Name})
		if err != nil {
			return TopicChange{}, err
		}
		if st, ok := states[spec.Name]; ok {
			c, err := planTopic(spec, &st)
			if err != nil {
				return TopicChange{}, err
			}
			return c, a.alter(ctx, c)
		}
		if err := sleep(ctx, describeRetry); err != nil {
			return TopicChange{}, fmt.Errorf("kafka topic %s exists but is not visible: %w", spec.Name, err)
		}
	}
}

// alter đặt các mục trong c.Set lên topic đã có; không có mục nào thì không gọi gì.
func (a *TopicAdmin) alter(ctx context.Context, c TopicChange) error {
	if len(c.Set) == 0 {
		return nil
	}
	var configs []kadm.AlterConfig
	for _, k := range slices.Sorted(maps.Keys(c.Set)) {
		v := c.Set[k]
		configs = append(configs, kadm.AlterConfig{Op: kadm.SetConfig, Name: k, Value: &v})
	}
	resp, err := a.adm.AlterTopicConfigs(ctx, configs, c.Spec.Name)
	if err != nil {
		return fmt.Errorf("configure kafka topic %s: %w", c.Spec.Name, err)
	}
	for _, r := range resp {
		if r.Err != nil {
			return fmt.Errorf("configure kafka topic %s: %w %s", r.Name, r.Err, r.ErrMessage)
		}
	}
	return nil
}

// describeTopics trả trạng thái của những topic trong names đang có trên Kafka; topic chưa có thì
// không nằm trong kết quả. Dùng chung cho siemctl (TopicAdmin) và bước kiểm lúc khởi động (Guard),
// nên hai bên đọc cùng một thứ. Broker trả lời metadata và broker trả lời cấu hình có thể khác
// nhau, nên "không biết topic" ở bước sau thì hỏi lại, tới khi ctx hết hạn.
func describeTopics(ctx context.Context, adm *kadm.Client, names []string) (map[string]topicState, error) {
	for {
		meta, err := adm.Metadata(ctx, names...)
		if err != nil {
			return nil, fmt.Errorf("read kafka metadata: %w", err)
		}
		states := map[string]topicState{}
		for _, name := range names {
			t, ok := meta.Topics[name]
			if !ok || errors.Is(t.Err, kerr.UnknownTopicOrPartition) {
				continue
			}
			if t.Err != nil {
				return nil, fmt.Errorf("kafka topic %s: %w", name, t.Err)
			}
			st := topicState{id: [16]byte(t.ID), partitions: len(t.Partitions), configs: map[string]string{}}
			for _, p := range t.Partitions {
				if n := len(p.Replicas); st.replicas == 0 || n < st.replicas {
					st.replicas = n
				}
			}
			states[name] = st
		}
		if len(states) == 0 {
			return states, nil
		}
		resp, err := adm.DescribeTopicConfigs(ctx, slices.Sorted(maps.Keys(states))...)
		if err != nil {
			return nil, fmt.Errorf("read kafka topic configs: %w", err)
		}
		lagging := false
		for _, r := range resp {
			if errors.Is(r.Err, kerr.UnknownTopicOrPartition) {
				lagging = true
				continue
			}
			if r.Err != nil {
				return nil, fmt.Errorf("read configs of kafka topic %s: %w", r.Name, r.Err)
			}
			for _, c := range r.Configs {
				states[r.Name].configs[c.Key] = c.MaybeValue()
			}
		}
		if !lagging {
			return states, nil
		}
		if err := sleep(ctx, describeRetry); err != nil {
			return nil, fmt.Errorf("read kafka topic configs: %w", err)
		}
	}
}

// sleep chờ d; trả lỗi của ctx nếu nó huỷ trước.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
