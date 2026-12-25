package powercut

import (
	"strconv"
	"strings"
)

// partitions là số partition của mỗi topic chính ở kiểu một máy.
const partitions = 12

// drained đọc đầu ra của kafka-consumer-groups: đủ hai nhóm, mỗi nhóm đủ mọi partition, và không partition nào còn bản ghi chưa
// đọc. Partition chưa có mốc in "-" ở cột mốc và cột lag; nó xong khi cuối topic cũng là 0.
//
// Lag âm cũng là hết việc: mốc đã chốt đứng sau cuối topic, tức là Kafka vừa mất những bản ghi đã nhận. Chỉ phép đối chứng gặp
// ca đó. Không tính nó là "chưa xong" thì bài chờ mãi, còn chỗ mất thì phép so sổ với kho nói ra.
func drained(out string) bool {
	seen := map[string]int{}
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 6 || (f[1] != "ingest.raw" && f[1] != "events.norm") {
			continue
		}
		end, lag := f[4], f[5]
		if lag == "-" {
			lag = end
		}
		if n, err := strconv.ParseInt(lag, 10, 64); err != nil || n > 0 {
			return false
		}
		seen[f[1]]++
	}
	return seen["ingest.raw"] == partitions && seen["events.norm"] == partitions
}
