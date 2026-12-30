package loggen

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"
)

// Framing là cách tách bản ghi trên một luồng byte. Ghi ra tệp hay gửi qua mạng
// đều đi qua Stream; chỉ khung khác nhau, nên chuỗi bản ghi và ground truth của
// cùng một seed không phụ thuộc đích ghi.
type Framing int

// Giá trị 0 là "chưa đặt" (quy-tac-code.md mục 7), để quên chọn khung thì Stream báo lỗi
// thay vì âm thầm dùng một khung mặc định.
const (
	// FramingLF kết thúc mỗi bản ghi bằng '\n': hợp với tệp và `tail -f`.
	FramingLF Framing = iota + 1
	// FramingOctetCounting đặt độ dài byte trước bản ghi, "MSG-LEN SP MSG"
	// (RFC 5425 mục 4.3, RFC 6587 mục 3.4.1). Là khung chuẩn của syslog TLS;
	// không phụ thuộc việc MSG có '\n' hay không.
	FramingOctetCounting
)

// flushEvery là chu kỳ đẩy bộ đệm ra đích. 200 ms đủ để `tail -f` và cửa nhận
// thấy log chảy đều mà vẫn gom được nhiều bản ghi vào một lần ghi.
const flushEvery = 200 * time.Millisecond

// Stats đếm số bản ghi đã ghi theo loại nguồn và theo kịch bản.
type Stats struct {
	Total      int
	ByKind     map[Kind]int
	ByScenario map[string]int
}

// newStats tạo Stats với hai map đã cấp, để add dùng được ngay (ghi vào map nil là panic).
func newStats() Stats {
	return Stats{ByKind: map[Kind]int{}, ByScenario: map[string]int{}}
}

// add đếm một bản ghi đã gửi đi. Không an toàn khi gọi đồng thời: người gọi có nhiều goroutine
// thì tự giữ khoá.
func (st *Stats) add(r Record) {
	st.Total++
	st.ByKind[r.Kind]++
	if r.Scenario != "" {
		st.ByScenario[r.Scenario]++
	}
}

// TruthLine là một dòng trong tệp ground truth (JSONL): một bản ghi tấn công đã ghi ra đích.
type TruthLine struct {
	Time     time.Time `json:"time"`
	Host     string    `json:"host"`
	Kind     Kind      `json:"kind"`
	Scenario string    `json:"scenario"`
	// SrcIP là IP của kẻ tấn công; vắng mặt khi kịch bản không có IP nguồn.
	SrcIP string `json:"src_ip,omitempty"`
	// User là tài khoản mà bản ghi nói tới; vắng mặt khi bản ghi không cần nó.
	User string `json:"user,omitempty"`
}

// truthLine đổi một bản ghi tấn công thành dòng đáp án. Dùng chung cho cả đường ghi luồng
// (Stream) và đường HTTP (HTTPSender), để hai đường không lệch nhau về trường.
func truthLine(r Record) TruthLine {
	return TruthLine{Time: r.Time, Host: r.Host, Kind: r.Kind, Scenario: r.Scenario, SrcIP: r.SrcIP, User: r.User}
}

// Stream đọc `in` cho tới khi kênh đóng, mã hoá từng bản ghi bằng enc, đóng khung
// theo framing rồi ghi vào w. Bản ghi tấn công được ghi thêm vào truth (nil = bỏ qua).
//
// Stream không nhận ctx: nó dừng khi generator đóng kênh (generator tự select với
// ctx.Done()), nhờ vậy mọi bản ghi đã sinh đều được ghi và ground truth khớp với log.
// Ghi bị chặn quá lâu là việc của w: Conn đặt hạn ghi và cắt ngay khi ctx bị huỷ.
// Lỗi ghi trả về ngay; người gọi phải đọc cạn `in` để generator thoát.
func Stream(w, truth io.Writer, enc Encoder, framing Framing, in <-chan Record) (Stats, error) {
	st := newStats()
	if framing != FramingLF && framing != FramingOctetCounting {
		return st, fmt.Errorf("loggen: unknown framing %d", framing)
	}

	// bufio.Writer gom nhiều lần ghi nhỏ thành một lần ghi lớn (64 KiB): giảm số
	// syscall và số bản ghi TLS đi hàng nghìn lần.
	bw := bufio.NewWriterSize(w, 64<<10)
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()

	var tw *json.Encoder
	if truth != nil {
		tw = json.NewEncoder(truth)
	}

	// Hai buffer tái sử dụng cho MỌI bản ghi: msg giữ bản ghi đã mã hoá, frame giữ
	// tiền tố độ dài. Octet-counting cần biết độ dài trước khi ghi nên phải mã hoá xong rồi mới đóng khung.
	msg := make([]byte, 0, 4096)
	frame := make([]byte, 0, 16)
	for {
		select {
		case r, ok := <-in:
			if !ok { // Kênh đã cạn: đẩy nốt phần trong bộ đệm.
				if err := bw.Flush(); err != nil {
					return st, fmt.Errorf("flush log: %w", err)
				}
				return st, nil
			}
			msg = enc.Encode(msg[:0], r)
			if err := writeFrame(bw, framing, frame[:0], msg); err != nil {
				return st, fmt.Errorf("write log: %w", err)
			}
			st.add(r)
			if r.Scenario != "" && tw != nil {
				if err := tw.Encode(truthLine(r)); err != nil {
					return st, fmt.Errorf("write ground truth: %w", err)
				}
			}
		case <-flush.C:
			if err := bw.Flush(); err != nil {
				return st, fmt.Errorf("flush log: %w", err)
			}
		}
	}
}

// writeFrame ghi một bản ghi đã mã hoá kèm khung. Ví dụ msg = "ok":
// LF ghi "ok\n"; octet-counting ghi "2 ok".
func writeFrame(bw *bufio.Writer, framing Framing, prefix, msg []byte) error {
	if framing == FramingOctetCounting {
		prefix = strconv.AppendInt(prefix, int64(len(msg)), 10) // "2"
		prefix = append(prefix, ' ')                            // "2 "
		if _, err := bw.Write(prefix); err != nil {
			return err
		}
		_, err := bw.Write(msg) // "2 ok"
		return err
	}
	if _, err := bw.Write(msg); err != nil {
		return err
	}
	return bw.WriteByte('\n') // "ok\n"
}
