package query

import "time"

// Tệp này là các kiểu của "lần đầu thấy" (ADR-0061, LLD 14 mục 3.1 tới 3.5) mà nhiều gói cùng nói: việc gom của detect,
// câu SQL của storage, và lệnh lookup first_seen_* của ngôn ngữ truy vấn. Ở đây vì detect không được import storage.

// SeenKind là loại của một khoá trong bảng first_seen. Giá trị zero không phải loại nào.
type SeenKind uint8

// Bốn loại của ADR-0061.
const (
	SeenDomain   SeenKind = iota + 1 // tên miền đã hỏi
	SeenDstIP                        // địa chỉ đích
	SeenFileHash                     // SHA-256 của tệp
	SeenUserIP                       // cặp người dùng và địa chỉ nguồn
)

// seenKindNames là tên ghi ở cột kind, và đuôi của tên bảng first_seen_* trong câu.
var seenKindNames = [...]string{SeenDomain: "domain", SeenDstIP: "dst_ip", SeenFileHash: "file_hash", SeenUserIP: "user_ip"}

// String trả tên của loại như ghi ở cột kind của bảng first_seen; "?" cho giá trị không phải loại nào.
func (k SeenKind) String() string {
	if k < SeenDomain || k > SeenUserIP {
		return "?"
	}
	return seenKindNames[k]
}

// SeenKinds trả đủ bốn loại theo thứ tự khai, cho nơi phải làm việc cho từng loại.
func SeenKinds() []SeenKind { return []SeenKind{SeenDomain, SeenDstIP, SeenFileHash, SeenUserIP} }

// Các dòng mốc của bảng first_seen, không phải khoá của loại nào (LLD 14 mục 3.1). kind của dòng là SeenMarkSince hay
// SeenMarkGap; key là SeenInit, SeenReady hay tên một loại.
const (
	SeenMarkSince = "_since" // lịch sử bắt đầu từ đâu
	SeenMarkGap   = "_gap"   // quãng bảng đầy, không ghi khoá của loại đó
	SeenInit      = "_init"  // mốc đầu của việc gom; mất dòng này là mất bảng
	SeenReady     = "_ready" // gom bù đã xong
)

// SeenSlice là một lát sự kiện mà việc first-seen gom một lần.
type SeenSlice struct {
	Range TimeRange
	// ByReceived: lọc theo received_at (gom bù); false: theo ingest_time (gom sự kiện mới vào kho).
	ByReceived bool
	Kinds      []SeenKind // loại còn được ghi khoá, tức chưa đầy
	Limit      int        // số khoá tối đa mỗi loại một lần ghi; phần thừa bị cắt
}

// SeenMark là một dòng mốc cần ghi. Ghi lại cùng (Kind, Key) thì bảng giữ First sớm nhất và Last muộn nhất.
type SeenMark struct {
	Kind, Key   string
	First, Last time.Time
}
