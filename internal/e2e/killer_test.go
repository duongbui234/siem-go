//go:build integration

package e2e_test

// Bộ giết của tiến trình con: bọc các kết nối đi ra Kafka, ClickHouse và PostgreSQL, soi byte, và gửi
// SIGKILL cho chính mình đúng một khe đã đặt tên (LLD 04 mục 3.12). Mã sản phẩm không có dòng nào
// dành cho việc này: thứ chạy trong tiến trình con là mã thật, chỉ dây mạng của nó bị nghe.
//
// Hai kiểu khe: "trước khi gói rời đi" (chết trong Write, byte chưa ra khỏi tiến trình) và "khi câu trả
// lời về" (chết trong Read, hệ bên kia đã làm xong nhưng mã sản phẩm chưa biết).

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/twmb/franz-go/pkg/kmsg"
)

// killableEnv bật việc bọc kết nối ở tiến trình con. Không đặt thì kết nối giữ nguyên, để các bài khác
// chạy đúng trên kiểu net.Conn mà thư viện thấy ở ngoài đời.
const killableEnv = "E2E_KILLABLE=1"

// killMarker đứng đầu dòng tiến trình con in ra ngay trước khi tự giết, kèm tên điểm. Bài cha đòi dòng
// này: chết vì lý do khác (panic, lỗi khởi động) thì không tính là đã thử điểm đó.
const killMarker = "E2E_KILL "

// afterPrefix đứng đầu tên của điểm ngẫu nhiên: "after:17" là chết ngay trước khi gói đi ra thứ 17 kể từ
// lúc đặt, tính chung mọi kết nối.
const afterPrefix = "after:"

// Mười ba điểm của LLD 04 mục 3.12, và bốn điểm của đọc bù (LLD 05 mục 3.4). Phần trước dấu chấm là tiến
// trình bị giết.
const (
	ingestBeforeProduce     = "ingest.before-produce"
	ingestAfterProduce      = "ingest.after-produce"
	normalizerBeforeProduce = "normalizer.before-produce"
	normalizerBeforeCommit  = "normalizer.before-commit"
	normalizerAfterCommit   = "normalizer.after-commit"
	sinkBeforeDeclare       = "sink.before-declare"
	sinkBeforeInsert        = "sink.before-insert"
	sinkBeforeCommit        = "sink.before-commit"
	sinkAfterCommit         = "sink.after-commit"
	jobsAfterAcquire        = "jobs.after-acquire"
	jobsBeforeCommit        = "jobs.before-commit"
	jobsAfterCommit         = "jobs.after-commit"
	jobsBeforeRefillNumber  = "jobs.before-refill-number"
	jobsBeforeRefill        = "jobs.before-refill"
	jobsAfterRefill         = "jobs.after-refill"
	jobsAfterMark           = "jobs.after-mark"
	apiDuringClose          = "api.during-close"
)

// killPoints là mọi tên hợp lệ; gõ sai tên thì lệnh đặt điểm bị từ chối thay vì không bao giờ nổ.
var killPoints = []string{
	ingestBeforeProduce, ingestAfterProduce,
	normalizerBeforeProduce, normalizerBeforeCommit, normalizerAfterCommit,
	sinkBeforeDeclare, sinkBeforeInsert, sinkBeforeCommit, sinkAfterCommit,
	jobsAfterAcquire, jobsBeforeCommit, jobsAfterCommit,
	jobsBeforeRefillNumber, jobsBeforeRefill, jobsAfterRefill, jobsAfterMark,
	apiDuringClose,
}

// Những đoạn byte nhận ra một gói. SQL nằm nguyên văn trên dây vì DSN của bài đặt
// default_query_exec_mode=exec: mặc định pgx chỉ gửi chữ của câu ở lần chuẩn bị đầu.
var (
	sinkIntent   = []byte("siem-sink-batch/")            // metadata khai dải của event-sink
	chInsert     = []byte("INSERT INTO events")          // câu ghi lô của event-sink, và của đọc bù trong jobs
	pgAcquire    = []byte("lease_epoch = s.lease_epoch") // cả hai câu nhận quyền của jobs
	pgAlert      = []byte("INSERT INTO siem.alerts")     // câu ghi cảnh báo, trong giao dịch của jobs
	pgCommit     = []byte("commit\x00")                  // câu kết giao dịch mà pgx gửi
	pgCloseAlert = []byte("SET status = 'closed'")       // câu đóng cảnh báo của api
	pgRefill     = []byte("refills = s.refills + 1")     // câu lấy số lần đọc bù của jobs
	pgMark       = []byte("verified_to = greatest(")     // câu ghi mốc đối soát của jobs
)

// killer giữ điểm đang đặt và những gì tiến trình đã làm, để một gói chỉ tính là đúng khe khi các bước
// đứng trước nó đã xảy ra. Mọi kết nối của tiến trình dùng chung một killer, nên các trường có khoá.
type killer struct {
	// mu bảo vệ các trường dưới
	mu       sync.Mutex
	armed    string // điểm đang đặt; rỗng: không giết
	left     int    // điểm ngẫu nhiên: còn bao nhiêu gói đi ra thì chết; 0: không đếm
	declared bool   // event-sink đã gửi commit khai dải
	inserted bool   // tiến trình đã gửi câu INSERT vào kho
	acquired bool   // jobs đã gửi câu nhận quyền
}

// action là việc một kết nối phải làm với gói vừa soi.
type action int

const (
	pass        action = iota // cứ gửi
	dieNow                    // chết trước khi gói rời đi
	dieOnAnswer               // gửi, rồi chết khi câu trả lời về
)

// arm đặt điểm giết. ack được gọi khi đang giữ khoá, nên dòng báo "đã đặt" luôn ra trước mọi cái chết
// do điểm đó gây ra: bài cha chờ dòng báo, và không được lỡ nó.
func (k *killer) arm(point string, ack func()) error {
	left := 0
	if count, ok := strings.CutPrefix(point, afterPrefix); ok {
		n, err := strconv.Atoi(count)
		if err != nil || n < 1 {
			return fmt.Errorf("điểm giết %q: muốn số gói dương", point)
		}
		left = n
	} else if !slices.Contains(killPoints, point) {
		return fmt.Errorf("không có điểm giết %q", point)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.armed, k.left = point, left
	ack()
	return nil
}

// die in dấu rồi giết chính tiến trình bằng SIGKILL: không defer nào chạy, không byte nào được gửi
// thêm, như mất điện. Không bao giờ trả về.
func (k *killer) die() {
	k.mu.Lock() // giữ luôn: không goroutine nào khác soi tiếp trong lúc nhân đang giết
	// Ghi thẳng bằng một lời gọi hệ thống: byte đã nằm trong ống thì bài cha đọc được dù tiến trình chết.
	_, _ = os.Stdout.WriteString("\n" + killMarker + k.armed + "\n")
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	select {}
}

// packet đếm một gói sắp đi ra, cho điểm ngẫu nhiên, và giết khi tới lượt. Gọi được từ nhiều goroutine.
func (k *killer) packet() {
	k.mu.Lock()
	last := k.left == 1
	if k.left > 0 {
		k.left--
	}
	k.mu.Unlock()
	if last {
		k.die()
	}
}

// kafkaRequest xét một yêu cầu Kafka sắp gửi, theo api_key của nó.
func (k *killer) kafkaRequest(key kmsg.Key, b []byte) action {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch key { //nolint:exhaustive // chỉ hai loại yêu cầu làm nên khe giết, mọi loại khác đi qua
	case kmsg.Produce:
		switch k.armed {
		case ingestBeforeProduce, normalizerBeforeProduce:
			return dieNow
		case ingestAfterProduce:
			return dieOnAnswer
		}
	case kmsg.OffsetCommit:
		// event-sink commit hai kiểu: khai dải (mang metadata) trước INSERT, và commit trơn sau đó.
		if bytes.Contains(b, sinkIntent) {
			k.declared = true
			if k.armed == sinkBeforeDeclare {
				return dieNow
			}
			return pass
		}
		switch {
		case k.armed == normalizerBeforeCommit, k.armed == sinkBeforeCommit && k.inserted:
			return dieNow
		case k.armed == normalizerAfterCommit, k.armed == sinkAfterCommit && k.inserted:
			return dieOnAnswer
		}
	}
	return pass
}

// clickhouseWrite xét một lần ghi ra ClickHouse.
func (k *killer) clickhouseWrite(b []byte) action {
	k.mu.Lock()
	defer k.mu.Unlock()
	// jobs chỉ nối ClickHouse khi chạy một luật, nên byte đầu tiên sau khi nhận quyền là trước mọi câu hỏi.
	if k.armed == jobsAfterAcquire && k.acquired {
		return dieNow
	}
	if bytes.Contains(b, chInsert) {
		if k.armed == sinkBeforeInsert && k.declared || k.armed == jobsBeforeRefill {
			return dieNow
		}
		k.inserted = true
	}
	return pass
}

// openTx là những gì giao dịch đang mở trên một kết nối PostgreSQL đã làm.
type openTx struct {
	alerted bool // đã ghi cảnh báo
	marked  bool // đã ghi mốc đối soát, ở một lượt có ghi bù
	closing bool // đã gửi câu đóng cảnh báo của api
}

// postgresWrite xét một lần ghi ra PostgreSQL. tx là trạng thái của riêng kết nối đó.
func (k *killer) postgresWrite(b []byte, tx *openTx) action {
	k.mu.Lock()
	defer k.mu.Unlock()
	if bytes.Contains(b, pgAcquire) {
		k.acquired = true
	}
	if bytes.Contains(b, pgAlert) {
		tx.alerted = true
	}
	// Mốc được ghi ở mọi lượt đối soát; chỉ lượt đã ghi bù mới là khe cần thử.
	if k.inserted && bytes.Contains(b, pgMark) {
		tx.marked = true
		if k.armed == jobsAfterRefill {
			return dieNow
		}
	}
	if bytes.Contains(b, pgCloseAlert) {
		tx.closing = true
	}
	if bytes.Contains(b, pgCommit) {
		done := *tx
		*tx = openTx{}
		switch {
		case k.armed == jobsBeforeCommit && done.alerted:
			return dieNow
		case k.armed == jobsAfterCommit && done.alerted, k.armed == jobsAfterMark && done.marked:
			return dieOnAnswer
		case k.armed == apiDuringClose && done.closing:
			return dieOnAnswer // đã ghi cả cảnh báo lẫn dòng kiểm toán, mà người gọi chưa biết
		}
	}
	if k.armed == jobsBeforeRefillNumber && bytes.Contains(b, pgRefill) {
		return dieNow
	}
	return pass
}

// dialFunc là kiểu của các tuỳ chọn With…Dial của app.
type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// wrap bọc mọi kết nối mà dial mở bằng around, khi tiến trình được phép bị giết.
func wrap(dial dialFunc, around func(net.Conn) net.Conn) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return around(c), nil
	}
}

// kafka bọc kết nối tới broker.
func (k *killer) kafka(dial dialFunc) dialFunc {
	return wrap(dial, func(c net.Conn) net.Conn { return &kafkaConn{Conn: c, k: k} })
}

// clickhouse bọc kết nối tới kho sự kiện.
func (k *killer) clickhouse(dial dialFunc) dialFunc {
	return wrap(dial, func(c net.Conn) net.Conn { return &clickhouseConn{Conn: c, k: k} })
}

// postgres bọc kết nối tới PostgreSQL.
func (k *killer) postgres(dial dialFunc) dialFunc {
	return wrap(dial, func(c net.Conn) net.Conn { return &postgresConn{Conn: c, k: k} })
}

// kafkaConn nghe giao thức Kafka. Yêu cầu: int32 độ dài, int16 api_key, int16 api_version, int32
// correlation_id. Câu trả lời: int32 độ dài, int32 correlation_id. franz-go ghi mỗi yêu cầu bằng một
// lần Write; nếu bản sau chia nhỏ thì điểm không nổ và bài đỏ, không xanh nhầm.
type kafkaConn struct {
	net.Conn
	k *killer

	// mu bảo vệ các trường dưới: franz-go ghi và đọc một kết nối từ hai goroutine
	mu      sync.Mutex
	waiting map[uint32]bool // correlation_id của yêu cầu mà câu trả lời của nó là điểm giết
	answers responseFrames
}

// Write soi đầu yêu cầu trước khi gửi.
func (c *kafkaConn) Write(b []byte) (int, error) {
	c.k.packet()
	if len(b) >= 12 {
		key := kmsg.Key(binary.BigEndian.Uint16(b[4:6])) //nolint:gosec // G115: api_key là int16 không âm
		switch c.k.kafkaRequest(key, b) {
		case pass:
		case dieNow:
			c.k.die()
		case dieOnAnswer:
			c.mu.Lock()
			if c.waiting == nil {
				c.waiting = map[uint32]bool{}
			}
			c.waiting[binary.BigEndian.Uint32(b[8:12])] = true
			c.mu.Unlock()
		}
	}
	return c.Conn.Write(b)
}

// Read ghép lại ranh giới khung của luồng trả lời, và chết trước khi trả cho franz-go những byte mang
// correlation_id đang chờ.
func (c *kafkaConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	hit := slices.ContainsFunc(c.answers.next(b[:n]), func(id uint32) bool { return c.waiting[id] })
	c.mu.Unlock()
	if hit {
		c.k.die()
	}
	return n, err
}

// responseFrames theo dõi ranh giới khung của luồng câu trả lời Kafka, dù Read cắt nó ở đâu. Không an
// toàn khi dùng đồng thời.
type responseFrames struct {
	head []byte // đầu của khung đang gom, tối đa 8 byte: độ dài và correlation_id
	skip int    // số byte còn lại của khung hiện tại
}

// next nuốt p và trả correlation_id của mọi khung mà p làm lộ ra.
func (f *responseFrames) next(p []byte) (ids []uint32) {
	for len(p) > 0 {
		if f.skip > 0 {
			n := min(f.skip, len(p))
			f.skip, p = f.skip-n, p[n:]
			continue
		}
		n := min(8-len(f.head), len(p))
		f.head, p = append(f.head, p[:n]...), p[n:]
		if len(f.head) == 8 {
			f.skip = max(int(binary.BigEndian.Uint32(f.head[:4]))-4, 0)
			ids = append(ids, binary.BigEndian.Uint32(f.head[4:]))
			f.head = f.head[:0]
		}
	}
	return ids
}

// clickhouseConn nghe giao thức gốc của ClickHouse. Chữ của câu không bị nén nên tìm thẳng được.
type clickhouseConn struct {
	net.Conn
	k *killer
}

// Write soi trước khi gửi.
func (c *clickhouseConn) Write(b []byte) (int, error) {
	c.k.packet()
	if c.k.clickhouseWrite(b) == dieNow {
		c.k.die()
	}
	return c.Conn.Write(b)
}

// postgresConn nghe giao thức PostgreSQL. pgx đi theo lượt hỏi đáp trên một kết nối, nên lần đọc có dữ
// liệu đầu tiên sau câu đang chờ là câu trả lời của chính nó.
type postgresConn struct {
	net.Conn
	k *killer

	// mu bảo vệ các trường dưới: pgx có thể đọc nền trong lúc đang ghi một gói lớn
	mu      sync.Mutex
	tx      openTx
	waiting bool // câu vừa gửi là điểm giết khi được trả lời
}

// Write soi trước khi gửi.
func (c *postgresConn) Write(b []byte) (int, error) {
	c.k.packet()
	c.mu.Lock()
	act := c.k.postgresWrite(b, &c.tx)
	c.waiting = c.waiting || act == dieOnAnswer
	c.mu.Unlock()
	if act == dieNow {
		c.k.die()
	}
	return c.Conn.Write(b)
}

// Read chết thay vì trả câu trả lời của câu đang chờ.
func (c *postgresConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	hit := c.waiting && n > 0
	c.mu.Unlock()
	if hit {
		c.k.die()
	}
	return n, err
}
