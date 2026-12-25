package kafkax

import (
	"maps"
	"strings"
	"testing"
	"time"
)

// Quyết định cho một topic: tạo, chỉnh, giữ giá trị mạnh hơn, hay từ chối vì không tự sửa được
// (LLD 02 mục 3.5).
func TestPlanTopic_INV01(t *testing.T) {
	t.Parallel()
	spec := TopicSpec{
		Name: "t", Partitions: 12, Replicas: 3, MinInSync: 2,
		RetentionBytes: 1000, Retention: time.Hour, SegmentBytes: 500,
	}
	good := map[string]string{
		"cleanup.policy": "delete", "max.message.bytes": "1048576", "min.insync.replicas": "2",
		"retention.bytes": "1000", "retention.ms": "3600000", "segment.bytes": "500",
		"unclean.leader.election.enable": "false",
	}
	with := func(changes map[string]string) map[string]string {
		m := maps.Clone(good)
		maps.Copy(m, changes)
		return m
	}
	state := func(configs map[string]string) *topicState {
		return &topicState{partitions: 12, replicas: 3, configs: configs}
	}
	tests := []struct {
		name string
		have *topicState
		set  map[string]string
		kept []string // mỗi phần tử là một đoạn phải có trong một dòng Kept
		err  []string // rỗng: không lỗi
	}{
		{name: "chưa có", have: nil, set: good},
		{name: "đúng rồi", have: state(good), set: map[string]string{}},
		{
			name: "giữ thiếu thì nâng", have: state(with(map[string]string{"retention.bytes": "10", "retention.ms": "5"})),
			set: map[string]string{"retention.bytes": "1000", "retention.ms": "3600000"},
		},
		{
			name: "giữ nhiều hơn thì để nguyên", have: state(with(map[string]string{"retention.bytes": "2000", "retention.ms": "7200000"})),
			set: map[string]string{}, kept: []string{"retention.bytes=2000, computed 1000", "retention.ms=7200000, computed 3600000"},
		},
		{
			name: "không giới hạn cũng là nhiều hơn", have: state(with(map[string]string{"retention.bytes": "-1"})),
			set: map[string]string{}, kept: []string{"retention.bytes=-1, computed 1000"},
		},
		{
			name: "ISR tối thiểu cao hơn thì để nguyên", have: state(with(map[string]string{"min.insync.replicas": "3"})),
			set: map[string]string{}, kept: []string{"min.insync.replicas=3, computed 2"},
		},
		{
			name: "cấu hình yếu thì sửa", have: state(with(map[string]string{
				"min.insync.replicas": "1", "unclean.leader.election.enable": "true", "cleanup.policy": "compact",
			})),
			set: map[string]string{"min.insync.replicas": "2", "unclean.leader.election.enable": "false", "cleanup.policy": "delete"},
		},
		{
			name: "sai số partition", have: &topicState{partitions: 48, replicas: 3, configs: good},
			err: []string{"t:", "48 partitions", "12"},
		},
		{
			name: "thiếu bản sao", have: &topicState{partitions: 12, replicas: 1, configs: good},
			err: []string{"t:", "replication factor is 1", "3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := planTopic(spec, tt.have)
			if len(tt.err) > 0 {
				for _, want := range tt.err {
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Errorf("lỗi = %v, muốn chứa %q", err, want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("planTopic: %v", err)
			}
			if got.Create != (tt.have == nil) || !maps.Equal(got.Set, tt.set) {
				t.Errorf("Create = %v, Set = %v; muốn %v, %v", got.Create, got.Set, tt.have == nil, tt.set)
			}
			if len(got.Kept) != len(tt.kept) {
				t.Fatalf("Kept = %q, muốn %q", got.Kept, tt.kept)
			}
			for i, want := range tt.kept {
				if !strings.Contains(got.Kept[i], want) {
					t.Errorf("Kept[%d] = %q, muốn chứa %q", i, got.Kept[i], want)
				}
			}
		})
	}
}

// TestStronger: mọi cặp của -1 (mãi mãi), nhỏ hơn, bằng và lớn hơn. Chỗ dễ sai là -1 ở phía cần: so như số
// thì bảy ngày "lớn hơn" -1, tức một topic đang xoá log theo giờ được coi là giữ lâu hơn mãi mãi.
func TestStronger(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		key, have, want string
		stronger        bool
	}{
		{cfgRetentionMs, "604800000", "-1", false},
		{cfgRetentionMs, "0", "-1", false},
		{cfgRetentionMs, "-1", "-1", true},
		{cfgRetentionMs, "-1", "604800000", true},
		{cfgRetentionMs, "1000", "2000", false},
		{cfgRetentionMs, "2000", "2000", false},
		{cfgRetentionMs, "3000", "2000", true},
		{cfgRetentionBytes, "9223372036854775807", "-1", false},
		{cfgRetentionBytes, "-1", "1000", true},
		{cfgRetentionBytes, "1001", "1000", true},
		{cfgMinInSync, "3", "2", true},
		{cfgMinInSync, "4", "2", false}, // chỉ có 3 bản sao: không bản ghi nào ghi được
		{cfgRetentionMs, "", "-1", false},
	} {
		if got := stronger(c.key, c.have, c.want, 3); got != c.stronger {
			t.Errorf("%s: đang có %q, cần %q → mạnh hơn = %v, muốn %v", c.key, c.have, c.want, got, c.stronger)
		}
	}
}

// Kiểu một máy đặt thêm flush.messages=1; kiểu khác không quản mục đó, nên giá trị đang có ở lại.
func TestPlanTopic_FlushEach(t *testing.T) {
	t.Parallel()
	got, err := planTopic(TopicSpec{Name: "t", Partitions: 1, Replicas: 1, MinInSync: 1, FlushEach: true}, nil)
	if err != nil || got.Set["flush.messages"] != "1" {
		t.Errorf("Set = %v, %v; muốn flush.messages=1", got.Set, err)
	}
	got, err = planTopic(TopicSpec{Name: "t", Partitions: 1, Replicas: 3, MinInSync: 2}, nil)
	if _, ok := got.Set["flush.messages"]; err != nil || ok {
		t.Errorf("Set = %v, %v; muốn không đụng flush.messages", got.Set, err)
	}
}
