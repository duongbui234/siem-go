package audit

import (
	"encoding/hex"
	"testing"
	"time"
)

// Seam: rowHash, công thức băm một dòng (LLD 07 mục 3.6). Nó là hợp đồng với mọi dòng đã ghi: đổi một byte
// trong cách ghép là `audit verify` báo gãy ở mọi bản cài đang chạy.

// TestAudit_HashGolden_T07 giữ công thức băm bằng các giá trị tính độc lập với mã Go (một đoạn Python ghép
// "siem-audit-v1", seq và giờ 8 byte big-endian, từng trường kèm độ dài 8 byte, rồi prev_hash, và băm
// SHA-256). Hai dòng cuối có cùng các byte chữ nhưng ranh giới trường khác nhau, nên phải ra hai mã khác.
func TestAudit_HashGolden_T07(t *testing.T) {
	t.Parallel()
	prev := make([]byte, 32)
	for i := range prev {
		prev[i] = byte(i)
	}
	tests := []struct {
		name string
		row  Row
		prev []byte
		want string
	}{
		{
			name: "dòng đầu của siemctl",
			row: Row{
				Seq: 1, At: atMicro(1_766_900_000_123_456), Actor: "cli:root", Action: "source.create", Object: "bastion",
				Result: OK, Detail: `{"parser":"sshd"}`,
			},
			prev: make([]byte, 32),
			want: "bee086593d63105a49c7a1261733e95ab6d4e60b7707603ef0105e70c1d9b041",
		},
		{
			name: "dòng của api có địa chỉ và chữ có dấu",
			row: Row{
				Seq: 300, At: atMicro(1), Actor: "truc-1", Action: "alert.close", Object: "5ce1", Result: Denied,
				ClientIP: "203.0.113.9", RequestID: "r-1", Detail: `{"note":"đã gọi"}`,
			},
			prev: prev,
			want: "f3c78fc3b153dd8ee66234d10b5aefb322e54a8dd29cc17e3fe32207d5150d86",
		},
		{
			name: "ab rồi c",
			row:  Row{Seq: 2, At: atMicro(2), Actor: "ab", Action: "c", Result: OK},
			prev: make([]byte, 32),
			want: "9fa5f2e02a25ea4804a61d273af80bc4064a0970f7c5dda7a925ededf8f24b4a",
		},
		{
			name: "a rồi bc",
			row:  Row{Seq: 2, At: atMicro(2), Actor: "a", Action: "bc", Result: OK},
			prev: make([]byte, 32),
			want: "56f5ac9188a528938f7c9a229bf6f2b2aae8f80c92bb8171cdd9a9ea7b14027f",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := rowHash(tt.row, tt.prev)
			if hex.EncodeToString(got[:]) != tt.want {
				t.Errorf("rowHash = %x, muốn %s", got, tt.want)
			}
		})
	}
}

// atMicro trả thời điểm cách mốc Unix n micro giây, theo UTC.
func atMicro(n int64) time.Time { return time.UnixMicro(n).UTC() }
