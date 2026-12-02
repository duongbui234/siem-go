package loggen

import (
	"fmt"
	"math/rand/v2"
	"time"
)

// Source sinh traffic BÌNH THƯỜNG của một loại nguồn (sshd, nginx...).
// Traffic tấn công do Scenario sinh (scenario.go).
//
// Vì sao truyền `rng *rand.Rand` vào thay vì gọi hàm ngẫu nhiên toàn cục:
//  1. Tái lập được (reproducible): cùng seed ⇒ cùng chuỗi log. Khi detector
//     bắt sai, ta chạy lại đúng y hệt để gỡ lỗi.
//  2. *rand.Rand KHÔNG an toàn khi nhiều goroutine dùng chung. Mỗi goroutine
//     giữ một rng riêng thì không cần khoá (lock), không tranh chấp.
//
// `*rand.Rand` là CON TRỎ tới rand.Rand. Go truyền mọi thứ theo GIÁ TRỊ (sao
// chép); muốn hàm được gọi dùng chung một đối tượng (để trạng thái rng tiến lên)
// thì truyền con trỏ. Object trong JS luôn được truyền theo tham chiếu nên
// bạn chưa phải nghĩ về chuyện này.
type Source interface {
	Kind() Kind
	Next(t time.Time, tenant string, rng *rand.Rand) Record
}

// WeightedSource gắn trọng số cho một Source: nginx sinh nhiều log hơn sshd
// rất nhiều, giống thực tế (web server là nguồn log ồn ào nhất).
type WeightedSource struct {
	Source Source
	Weight int
}

// DefaultSources trả về bốn nguồn với tỉ lệ gần giống một doanh nghiệp nhỏ:
// web chiếm phần lớn, rồi firewall, máy trạm Windows, cuối cùng là SSH.
func DefaultSources() []WeightedSource {
	return []WeightedSource{
		{Source: SSHD{}, Weight: 5},
		{Source: Nginx{}, Weight: 50},
		{Source: Sysmon{}, Weight: 15},
		{Source: Firewall{}, Weight: 30},
	}
}

// pick chọn một phần tử theo trọng số. Thuật toán: rút số ngẫu nhiên trong
// [0, tổng trọng số), rồi trừ dần để mỗi nguồn chiếm đúng số ô bằng trọng số của nó.
func pick(sources []WeightedSource, total int, rng *rand.Rand) Source {
	n := rng.IntN(total) // nguồn mặc định: total = 100; giả sử n = 12
	for _, ws := range sources {
		if n < ws.Weight { // SSHD: 12 < 5 sai. Nginx: 7 < 50 đúng.
			return ws.Source // trả về Nginx ở lượt thứ hai
		}
		n -= ws.Weight // sau lượt SSHD: 12 - 5 = 7
	}
	// Không thể tới đây nếu total đúng là tổng trọng số. panic dành cho lỗi
	// LẬP TRÌNH (bất biến bị vi phạm), không dùng cho lỗi bình thường như
	// mạng hỏng hay input sai; những lỗi đó trả về `error`.
	panic("loggen: tổng trọng số không khớp danh sách nguồn")
}

// oneOf trả về một phần tử ngẫu nhiên của slice.
//
// `[T any]` là GENERICS (có từ Go 1.18), giống `function oneOf<T>(xs: T[]): T`.
// Slice `[]T` ≈ mảng động trong TS; khác ở chỗ slice là một "cửa sổ" nhìn vào
// một mảng bên dưới (con trỏ, độ dài, sức chứa). Xem docs/go-cho-dev-ts.md.
func oneOf[T any](rng *rand.Rand, xs []T) T {
	return xs[rng.IntN(len(xs))] // xs = ["a", "b"], nếu rút 1 ⇒ trả về "b"
}

// hostName tạo tên máy theo tenant, ví dụ hostName("acme", "web", 2) = "acme-web-02".
// %02d: số nguyên, đệm số 0 cho đủ 2 chữ số.
func hostName(tenant, role string, n int) string {
	return fmt.Sprintf("%s-%s-%02d", tenant, role, n) // "acme", "web", 2 ⇒ "acme-web-02"
}

// internalIP trả về IP trong mạng nội bộ 10.0.0.0/8 (RFC 1918).
func internalIP(rng *rand.Rand) string {
	return fmt.Sprintf("10.%d.%d.%d", rng.IntN(4), rng.IntN(256), 1+rng.IntN(254))
}

// externalPrefixes là vài dải IP public thật để về sau (ngày 5) bước làm giàu
// GeoIP tra ra quốc gia. Chọn rải nhiều nước, gồm cả Việt Nam.
var externalPrefixes = []string{
	"14.161.",  // VN
	"113.160.", // VN
	"171.244.", // VN
	"42.112.",  // VN
	"52.95.",   // US (cloud)
	"104.28.",  // US (CDN)
	"5.188.",   // RU
	"45.155.",  // DE/NL hosting
	"185.220.", // nhiều Tor exit node
	"61.177.",  // CN
	"222.186.", // CN
	"118.69.",  // VN
}

// externalIP trả về một IP public ngẫu nhiên.
func externalIP(rng *rand.Rand) string {
	return oneOf(rng, externalPrefixes) + fmt.Sprintf("%d.%d", rng.IntN(256), 1+rng.IntN(254))
}

// ephemeralPort: cổng nguồn tạm mà hệ điều hành cấp cho phía client.
func ephemeralPort(rng *rand.Rand) int {
	return 32768 + rng.IntN(28232) // 32768..60999, dải mặc định của Linux
}
