package query

import (
	"errors"
	"slices"
	"strings"
	"time"
)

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

// SeenPrefix mở đầu tên bốn bảng first_seen_* viết được sau "lookup". Tên bảng tra của người dùng không được mở đầu bằng
// nó (ADR-0061), để một câu đọc "first_seen_…" chỉ có một nghĩa.
const SeenPrefix = "first_seen_"

// Hai cột mà lệnh lookup first_seen_* đặt ra, và hai giá trị của cột known (ADR-0061).
const (
	seenKnownColumn = "known"
	seenAgeColumn   = "age"
	// SeenYes: loại đó có lịch sử đủ 14 ngày trước sự kiện. SeenNo: chưa đủ, hay sự kiện rơi vào quãng bảng đầy, nên
	// không nói được giá trị mới hay cũ.
	SeenYes = "yes"
	SeenNo  = "no"
)

// ErrNeedAllSources là câu đọc first_seen_* chạy bằng một tập nguồn có giới hạn: bảng gom từ mọi nguồn, nên trả lời nó
// cho người chỉ xem vài nguồn là lộ điều đã xuất hiện ở nguồn khác (T-89). API và web trả 403 kèm câu này.
var ErrNeedAllSources = errors.New("lookup first_seen_… needs permission to read every log source: it is built from all of them")

// SeenTableName trả tên bảng của loại k như viết trong câu.
func (k SeenKind) SeenTableName() string { return SeenPrefix + k.String() }

// Fields trả các trường sự kiện mà lệnh lookup của loại k đọc, đúng thứ tự viết trong câu (LLD 14 mục 3.4). Chỉ đúng
// những trường này: khoá của bảng được gom từ các cột đó, nên tra bằng trường khác luôn ra "mới".
func (k SeenKind) Fields() []Field {
	switch k {
	case SeenDomain:
		return []Field{FieldDNSQuery}
	case SeenDstIP:
		return []Field{FieldDstIP}
	case SeenFileHash:
		return []Field{FieldFileSHA256}
	case SeenUserIP:
		return []Field{FieldUserName, FieldSrcIP}
	}
	return nil
}

// seenKindOf trả loại mà tên bảng table chỉ tới; ok = false khi table không phải một trong bốn bảng first_seen_*.
func seenKindOf(table string) (SeenKind, bool) {
	name, found := strings.CutPrefix(table, SeenPrefix)
	for _, k := range SeenKinds() {
		if found && name == k.String() {
			return k, true
		}
	}
	return 0, false
}

// SeenLookup là một lệnh lookup first_seen_* ở dạng kho làm được: loại của bảng, và ô trên dòng của hai cột nó đặt.
type SeenLookup struct {
	Kind       SeenKind
	Known, Age Field
}

// SeenValue là câu trả lời của kho cho một SeenLookup trên một sự kiện.
type SeenValue struct {
	// Known là SeenYes, SeenNo, hay rỗng khi sự kiện không có khoá (trường trống).
	Known string
	// Age là số giây từ lần đầu thấy khoá tới giờ nhận của sự kiện; chỉ có nghĩa khi HasAge, tức Known = SeenYes.
	Age    int64
	HasAge bool
}

// seenLookup trả l, một lệnh first_seen_*, ở dạng kho làm được.
func (l *Lookup) seenLookup() SeenLookup {
	return SeenLookup{Kind: l.Seen, Known: l.Cols[0].Field, Age: l.Cols[1].Field}
}

// applyStub điền hai cột như một kho đã đủ lịch sử và thấy khoá lần đầu ngay lúc này: known = yes và age = 0 khi mọi
// trường khoá của loại có giá trị, không thì để trống cả hai. Chỉ bản sao của StubSeen gọi nó.
func (l *Lookup) applyStub(r *Row) {
	known, age := SeenYes, "0"
	for _, f := range l.Seen.Fields() {
		if r.text(f) == "" {
			known, age = "", ""
		}
	}
	r.set(l.Cols[0].Field, known)
	r.set(l.Cols[1].Field, age)
}

// seenLookups trả các lệnh first_seen_* của p theo thứ tự viết; rỗng khi câu không đọc bảng nào trong đó. Chúng chỉ đứng
// trong Pre: seenCommand từ chối lệnh đứng sau lệnh gom.
func (p *Plan) seenLookups() []SeenLookup {
	var out []SeenLookup
	for _, s := range p.Pre {
		if l, ok := s.(*Lookup); ok && l.Seen != 0 {
			out = append(out, l.seenLookup())
		}
	}
	return out
}

// ReadsSeen báo câu đọc một bảng first_seen_*: câu như vậy đòi quyền đọc mọi nguồn (ErrNeedAllSources), và trong các loại
// luật chỉ luật theo lịch được dùng. Hàm thuần.
func (p *Plan) ReadsSeen() bool { return len(p.seenLookups()) > 0 }

// StubSeen trả bản sao của p mà mỗi lệnh first_seen_* tự điền cột thay cho kho: khoá có giá trị là "đã biết, tuổi 0".
// Dùng cho mẫu của luật (F-21, ADR-0060) và cho kho giả trong test, những chỗ không có bảng first_seen: chúng chứng được
// bộ lọc và khoá, không chứng được ngưỡng tuổi. p không đổi; câu không đọc bảng nào thì trả chính p.
func (p *Plan) StubSeen() *Plan {
	if !p.ReadsSeen() {
		return p
	}
	out := *p
	out.Pre = slices.Clone(p.Pre)
	for i, s := range out.Pre {
		if l, ok := s.(*Lookup); ok && l.Seen != 0 {
			stub := *l
			stub.stub = true
			out.Pre[i] = &stub
		}
	}
	return &out
}

// IngestedBefore trả bản sao của p chỉ đọc sự kiện mà kho nhận trước t (theo ingest_time), làm tròn xuống mili giây như
// cột của kho. Bộ chạy luật dùng nó cho luật đọc first_seen_*: sự kiện vào kho sau chỗ việc gom đã đi tới có thể mang
// khoá chưa gom, nên tuổi tính ra nhỏ hơn thật, và cửa sổ tính lại sau này lại ra khác (INV-08). Chúng không mất: khi mốc
// gom đã qua chúng, lần chạy đó tính lại cửa sổ. p không đổi; t zero là không chặn.
func (p *Plan) IngestedBefore(t time.Time) *Plan {
	out := *p
	out.ingestBefore = t.Truncate(time.Millisecond)
	return &out
}

// tableLookups bỏ các lệnh first_seen_* khỏi ls: đường đọc dòng đưa chúng cho kho ở ScanPlan.Seen, còn ScanPlan.Lookups
// chỉ chở lệnh dùng để lọc sớm bằng bảng tra.
func tableLookups(ls []StoreLookup) []StoreLookup {
	return slices.DeleteFunc(slices.Clone(ls), func(l StoreLookup) bool { return l.Seen != nil })
}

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

// SeenEntry là một dòng của SeenHistory: một khoá đã thấy, hai mốc là giờ nhận.
type SeenEntry struct {
	// Value là phần khoá cho người đọc: địa chỉ nguồn của cặp người và IP; rỗng cho loại tra đúng một giá trị (IP đích).
	Value       string
	First, Last time.Time
}

// SeenHistory là lịch sử lần đầu thấy của một giá trị, cho ô "seen" của trang hồ sơ (LLD 14 mục 3.5). Nó nằm ở gói này
// vì storage đọc ra và dashboard hiện, mà hai gói không được import nhau.
type SeenHistory struct {
	Entries []SeenEntry // mới thấy lần đầu nhất đứng trước
	// Since là lúc lịch sử của loại này bắt đầu; zero khi việc gom bù chưa xong, nên chưa nói được gì về "lần đầu".
	Since time.Time
	// More: còn dòng ngoài trần đã hỏi. Gap: bảng từng đầy ở loại này, nên lần đầu của vài khoá có thể muộn hơn thật.
	More, Gap bool
}
