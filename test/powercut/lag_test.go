package powercut

import (
	"fmt"
	"strings"
	"testing"
)

// TestDrained: đọc hết, chưa có mốc nào, và Kafka vừa mất dữ liệu đều là xong; còn một bản ghi chưa đọc, thiếu một nhóm hay thiếu một
// partition thì chưa.
func TestDrained(t *testing.T) {
	t.Parallel()
	// describe dựng đầu ra của kafka-consumer-groups; row thay cột mốc, cuối, lag của partition 5 ở topic events.norm.
	describe := func(row string, skip int) string {
		var b strings.Builder
		for _, g := range []struct{ group, topic string }{{"normalizer", "ingest.raw"}, {"event-sink", "events.norm"}} {
			b.WriteString("\nGROUP TOPIC PARTITION CURRENT-OFFSET LOG-END-OFFSET LAG CONSUMER-ID HOST CLIENT-ID\n")
			for p := range partitions {
				offsets := "42 42 0"
				if g.topic == "events.norm" {
					if p == skip {
						continue
					}
					if p == 5 {
						offsets = row
					}
				}
				fmt.Fprintf(&b, "%s %s %d %s single-1 /10.91.84.1 client\n", g.group, g.topic, p, offsets)
			}
		}
		return b.String()
	}
	for _, tt := range []struct {
		name, out string
		want      bool
	}{
		{"đọc hết", describe("7 7 0", -1), true},
		{"partition trống, chưa có mốc", describe("- 0 -", -1), true},
		{"Kafka mất bản ghi đã nhận", describe("424 0 -424", -1), true},
		{"còn một bản ghi", describe("6 7 1", -1), false},
		{"có bản ghi mà chưa đọc lần nào", describe("- 7 -", -1), false},
		{"thiếu một partition", describe("7 7 0", 3), false},
		{"công cụ báo lỗi", "Error: Executing consumer group command failed", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := drained(tt.out); got != tt.want {
				t.Errorf("drained() = %v, muốn %v:\n%s", got, tt.want, tt.out)
			}
		})
	}
}
