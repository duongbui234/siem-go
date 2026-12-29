// Package mmdb đọc tệp MMDB (định dạng cơ sở dữ liệu IP của MaxMind, DB-IP dùng lại): một cây nhị phân theo từng bit
// của địa chỉ, sau đó là phần dữ liệu tự mô tả, và một khối metadata ở cuối tệp. Viết theo đặc tả
// https://maxmind.github.io/MaxMind-DB/ (LLD 11b mục 1), không đọc mã của thư viện nào.
//
// Tệp đến từ ngoài (tải hằng tháng, hay người vận hành trỏ tới tệp của mình), nên mọi độ dài, vị trí và loại đều được
// kiểm trước khi dùng, và mỗi lần giải mã có trần độ sâu, số giá trị và số byte chép: một tệp cố ý xoắn không làm
// panic, treo hay ngốn RAM (T-09). Gói chỉ đọc byte đã nằm trong RAM; nó không gọi mạng và không ghi log.
package mmdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"
)

const (
	// maxFileBytes là cỡ tệp lớn nhất Open nhận (kế hoạch 3B mục 6). DB-IP City hôm nay 120 MB.
	maxFileBytes = 512 << 20
	// maxMetadataBytes là đoạn cuối tệp mà dấu metadata phải nằm trong, theo đặc tả.
	maxMetadataBytes = 128 << 10
	// separatorBytes là 16 byte 0 ngăn cây tìm với phần dữ liệu; vị trí dữ liệu trong cây tính kèm nó.
	separatorBytes = 16
)

// metadataMarker đánh dấu chỗ bắt đầu metadata. Lần xuất hiện CUỐI cùng mới tính: phần dữ liệu được phép chứa cùng
// chuỗi byte này.
var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// ErrCorrupt nghĩa là tệp không đúng định dạng, hay xoắn tới mức vượt trần. Mọi lỗi giải mã đều bọc nó.
var ErrCorrupt = errors.New("corrupt mmdb")

// corrupt tạo một lỗi bọc ErrCorrupt kèm mô tả. Người gọi phân biệt bằng errors.Is; mô tả chỉ để người đọc log.
func corrupt(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrCorrupt}, args...)...)
}

// Metadata là những gì tệp tự khai mà siem-go dùng tới.
type Metadata struct {
	DatabaseType string    // ví dụ "DBIP-City-Lite"
	IPVersion    int       // 4 hoặc 6
	RecordSize   int       // 24, 28 hoặc 32 bit mỗi bản ghi của cây
	NodeCount    int       // số nút của cây; thay đổi theo số dải, nên dùng để phát hiện tệp bị co (ticket 16)
	Built        time.Time // lúc dựng tệp; zero khi tệp ghi một số vô lý
}

// Reader là một tệp MMDB đã mở. Bất biến sau New, nên nhiều goroutine dùng chung được mà không cần khoá; đổi tệp khi
// đang chạy là đổi cả con trỏ *Reader.
type Reader struct {
	tree      []byte   // cây tìm: NodeCount nút, mỗi nút hai bản ghi
	data      []byte   // phần dữ liệu, không gồm 16 byte phân cách; vị trí trong con trỏ tính từ đầu đoạn này
	meta      Metadata //
	ipv4Start uint     // nút (hay bản ghi) đạt tới sau 96 bit 0 của cây IPv6, để tra IPv4 khỏi đi lại đoạn đó
}

// Open đọc cả tệp path vào RAM rồi mở. Đọc cả tệp thay vì mmap, vì tệp mmap bị cắt ngắn khi đang đọc thì tiến trình
// nhận SIGBUS và chết, và Go không recover được lỗi đó; cái giá là khoảng cỡ tệp RAM (kế hoạch 3B mục 3B.3).
//
// Tệp không phải tệp thường, lớn hơn 512 MiB, hay không đúng định dạng thì trả lỗi. Chặn khi đọc đĩa.
func Open(path string) (*Reader, error) {
	// Hỏi trước khi mở: mở một FIFO không có người ghi sẽ treo mãi.
	info, err := os.Stat(path) //nolint:gosec // đường dẫn do người vận hành đặt trong cấu hình
	if err != nil {
		return nil, fmt.Errorf("stat mmdb: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("open mmdb %s: not a regular file", path)
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("open mmdb %s: %d bytes is over the %d byte limit", path, info.Size(), maxFileBytes)
	}
	f, err := os.Open(path) //nolint:gosec // đường dẫn do người vận hành đặt trong cấu hình
	if err != nil {
		return nil, fmt.Errorf("open mmdb: %w", err)
	}
	defer func() { _ = f.Close() }() // đóng tệp chỉ đọc không làm mất gì

	// Cấp đúng cỡ một lần: io.ReadAll nới đệm nhiều lần và đỉnh RAM gấp đôi với tệp trăm MB. Tệp ngắn đi giữa chừng
	// thì ReadFull báo lỗi; tệp dài ra thì phần thêm bị bỏ, và metadata (ở cuối) mất nên New báo lỗi.
	raw := make([]byte, info.Size())
	if _, err := io.ReadFull(f, raw); err != nil {
		return nil, fmt.Errorf("read mmdb %s: %w", path, err)
	}
	r, err := New(raw)
	if err != nil {
		return nil, fmt.Errorf("open mmdb %s: %w", path, err)
	}
	return r, nil
}

// New mở một tệp MMDB đã nằm trong RAM. Reader giữ tham chiếu tới data nên người gọi không được sửa nó sau đó.
//
// Kiểm: có dấu metadata; metadata giải mã được, không lặp khoá; bản định dạng chính là 2; record_size và ip_version hợp
// lệ; cây, 16 byte phân cách và dấu metadata nằm đúng thứ tự. Không đi hết cây và không giải mã bản ghi: chỗ hỏng ở
// giữa tệp lộ ra khi tra, bằng lỗi ErrCorrupt. Metadata nằm cuối tệp, nên tệp bị cắt ở đâu cũng mở lỗi.
func New(data []byte) (*Reader, error) {
	tail := data[max(0, len(data)-maxMetadataBytes):]
	at := bytes.LastIndex(tail, metadataMarker)
	if at < 0 {
		return nil, corrupt("no metadata marker")
	}
	markerStart := len(data) - len(tail) + at
	meta, err := decodeMetadata(data[markerStart+len(metadataMarker):])
	if err != nil {
		return nil, fmt.Errorf("decode mmdb metadata: %w", err)
	}

	// Phép nhân trên uint64: node_count là 32 bit và một nút tối đa 8 byte, nên không tràn được.
	treeSize := uint64(meta.NodeCount) * uint64(meta.RecordSize/4) //nolint:gosec // cả hai đã kiểm là dương
	if treeSize+separatorBytes > uint64(markerStart) {             //nolint:gosec // vị trí trong slice không âm
		return nil, corrupt("search tree of %d nodes does not fit before the metadata", meta.NodeCount)
	}
	separator := data[treeSize : treeSize+separatorBytes]
	if !bytes.Equal(separator, make([]byte, separatorBytes)) {
		return nil, corrupt("data section separator is not zero")
	}
	r := &Reader{tree: data[:treeSize], data: data[treeSize+separatorBytes : markerStart], meta: meta}

	// Trong cây IPv6, địa chỉ IPv4 nằm ở ::/96, tức 96 lần đi sang trái từ gốc. Đi sẵn một lần.
	if meta.IPVersion == 6 {
		node := uint(0)
		for range 96 {
			if node >= uint(meta.NodeCount) { //nolint:gosec // NodeCount dương
				break
			}
			node = r.record(node, 0)
		}
		r.ipv4Start = node
	}
	return r, nil
}

// decodeMetadata giải mã khối metadata và kiểm các khoá siem-go cần. Con trỏ trong metadata tính từ đầu khối, nên nó
// được giải mã như một phần dữ liệu riêng. Khoá lặp bị từ chối theo đặc tả: hai bộ đọc lấy bản đầu và bản cuối sẽ
// hiểu khác nhau cùng một tệp.
func decodeMetadata(section []byte) (Metadata, error) {
	d := newDecoder(section)
	d.uniqueKeys = true
	v, _, err := d.value(0, 0)
	if err != nil {
		return Metadata{}, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Metadata{}, corrupt("metadata is not a map")
	}
	// number đọc một khoá số bắt buộc; thiếu hay sai loại là tệp hỏng.
	number := func(key string) (uint64, error) {
		n, ok := m[key].(uint64)
		if !ok {
			return 0, corrupt("metadata %s is missing or not an unsigned integer", key)
		}
		return n, nil
	}
	major, err := number("binary_format_major_version")
	if err != nil {
		return Metadata{}, err
	}
	if major != 2 {
		return Metadata{}, corrupt("unsupported binary format version %d", major)
	}
	recordSize, err := number("record_size")
	if err != nil {
		return Metadata{}, err
	}
	if recordSize != 24 && recordSize != 28 && recordSize != 32 {
		return Metadata{}, corrupt("unsupported record size %d", recordSize)
	}
	ipVersion, err := number("ip_version")
	if err != nil {
		return Metadata{}, err
	}
	if ipVersion != 4 && ipVersion != 6 {
		return Metadata{}, corrupt("unsupported ip version %d", ipVersion)
	}
	nodes, err := number("node_count")
	if err != nil {
		return Metadata{}, err
	}
	if nodes == 0 || nodes > 1<<32-1 {
		return Metadata{}, corrupt("node count %d out of range", nodes)
	}
	epoch, err := number("build_epoch")
	if err != nil {
		return Metadata{}, err
	}
	dbType, ok := m["database_type"].(string)
	if !ok {
		return Metadata{}, corrupt("metadata database_type is missing or not a string")
	}
	meta := Metadata{
		DatabaseType: dbType,
		IPVersion:    int(ipVersion),  //nolint:gosec // 4 hoặc 6
		RecordSize:   int(recordSize), //nolint:gosec // 24, 28 hoặc 32
		NodeCount:    int(nodes),      //nolint:gosec // đã chặn trên 2^32−1
	}
	// Một số giây sau năm 9999 không phải ngày dựng thật; đổi nó sang time.Time sẽ tràn.
	if epoch < 253402300800 {
		meta.Built = time.Unix(int64(epoch), 0).UTC() //nolint:gosec // vừa chặn trên
	}
	return meta, nil
}

// Metadata trả những gì tệp tự khai.
func (r *Reader) Metadata() Metadata { return r.meta }

// Lookup tìm mạng chứa addr và trả bản ghi của nó (chưa giải mã). found=false, không lỗi, khi tệp không có mạng nào
// chứa địa chỉ, gồm cả địa chỉ IPv6 tra trong tệp chỉ có IPv4. Địa chỉ IPv4 viết dạng ::ffff: được tra như IPv4.
//
// Lỗi khi addr không hợp lệ (netip.Addr rỗng) hay cây trỏ ra ngoài phần dữ liệu. Không cấp phát, tối đa 128 bước.
func (r *Reader) Lookup(addr netip.Addr) (Record, bool, error) {
	if !addr.IsValid() {
		return Record{}, false, errors.New("lookup mmdb: invalid address")
	}
	addr = addr.Unmap()

	// key là địa chỉ dạng byte, bit cao nhất đi trước; node là chỗ bắt đầu trong cây.
	var (
		buf  [16]byte
		key  []byte
		node uint
	)
	switch {
	case addr.Is4():
		b := addr.As4()
		copy(buf[:], b[:])
		key, node = buf[:4], r.ipv4Start
	case r.meta.IPVersion == 4:
		return Record{}, false, nil
	default:
		buf = addr.As16()
		key = buf[:]
	}

	nodes := uint(r.meta.NodeCount) //nolint:gosec // NodeCount dương
	for i := 0; i < len(key)*8 && node < nodes; i++ {
		node = r.record(node, key[i/8]>>(7-i%8)&1)
	}
	switch {
	case node == nodes:
		return Record{}, false, nil
	case node < nodes:
		return Record{}, false, corrupt("search tree is deeper than the address")
	}
	// Giá trị lớn hơn số nút là vị trí dữ liệu, tính cả 16 byte phân cách; các giá trị trỏ vào chính 16 byte đó sai.
	offset := node - nodes
	if offset < separatorBytes || offset-separatorBytes >= uint(len(r.data)) {
		return Record{}, false, corrupt("search tree points outside the data section")
	}
	return Record{r: r, offset: int(offset - separatorBytes)}, true, nil //nolint:gosec // nhỏ hơn len(r.data)
}

// record đọc bản ghi trái (bit 0) hay phải (bit 1) của nút node. Người gọi bảo đảm node < NodeCount, nên mọi chỉ số
// nằm trong cây (New đã kiểm cỡ cây). Ba bố cục theo đặc tả; bản 28 bit ghép 4 bit cao của mỗi bên vào byte giữa.
func (r *Reader) record(node uint, bit byte) uint {
	switch r.meta.RecordSize {
	case 24:
		b := r.tree[node*6+uint(bit)*3:]
		return uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
	case 28:
		b := r.tree[node*7 : node*7+7]
		if bit == 0 {
			return uint(b[3]&0xf0)<<20 | uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
		}
		return uint(b[3]&0x0f)<<24 | uint(b[4])<<16 | uint(b[5])<<8 | uint(b[6])
	default: // 32: decodeMetadata đã chặn mọi cỡ khác
		return uint(binary.BigEndian.Uint32(r.tree[node*8+uint(bit)*4:]))
	}
}
