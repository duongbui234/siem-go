package kafkax

import (
	"math"
	"slices"
)

// Phần tính của phép đo hàng đợi (LLD 05 mục 3.6). Không hỏi Kafka, không đọc đồng hồ, không khoá: mọi
// thứ đi vào bằng tham số, nên mọi ca hỏng thử được bằng số. fill.go lo phần còn lại.

const (
	// maxSamples là trần số mẫu mỗi partition. Quá trần thì gộp hai mẫu kề nhau, nên hàng đợi ứ bao lâu
	// cũng chỉ tốn khoảng 100 KB, đổi lại mẫu cũ thô dần.
	maxSamples = 4096
	// rateWindow là số mẫu gần nhất dùng để đoán cỡ một bản ghi khi Kafka vừa xoá đoạn cũ.
	rateWindow = 10
	// minOwnRecords là số bản ghi tiến trình phải đã ghi thì cỡ trung bình của chúng mới được dùng để đoán
	// cỡ của phần đầu. Ít hơn thì một dòng dài lẻ loi làm hàng đợi trông như sắp đầy.
	minOwnRecords = 100
)

// sample là phần thêm vào giữa hai lần đo: mọi bản ghi từ offset cuối của mẫu trước tới end, không gồm
// end, nặng bytes byte trên đĩa.
type sample struct{ end, bytes int64 }

// reading là điều một lần đo biết về một partition.
type reading struct {
	start, end int64 // offset đầu Kafka còn giữ, và offset cuối mà nhóm đọc thấy được
	// size là byte trên đĩa, hỏi TRƯỚC end. Nó vẫn có thể gồm vài bản ghi từ end trở đi: leader tính cả lô
	// chưa đủ bản sao, còn end thì không.
	size    int64
	leader  int32 // broker mà size được lấy từ đó
	written int64 // tổng byte tiến trình này đã ghi vào partition, đọc trước khi hỏi Kafka
}

// backlog nhớ byte của một partition nằm ở khoảng offset nào. Kafka chỉ cho biết tổng cỡ, không cho
// biết một offset nằm ở byte thứ mấy, nên phải tự nhớ mỗi lần cỡ tăng thêm:
//
//	|---- phần đầu ----|- mẫu -|- mẫu -|- mẫu -|
//	start            origin                    end
//
// Phần đầu là thứ có từ trước lần đo đầu tiên: chỉ biết tổng cỡ của nó. Không dùng đồng thời được.
type backlog struct {
	last reading // lần đo trước
	seen bool    // đã có lần đo nào chưa
	// resumed: mọi điều ở đây là của tiến trình trước, và tiến trình này chưa đo lần nào (memory.go).
	resumed bool
	cut     bool  // lần đo trước thấy Kafka vừa xoá đoạn cũ
	origin  int64 // từ đây trở đi thì biết byte nằm ở đâu
	// samples theo thứ tự offset, end tăng dần, mọi end đều lớn hơn origin.
	samples []sample
	// rates là số byte mỗi bản ghi của những mẫu gần nhất đo được thẳng, không qua phép đoán.
	rates []float64
}

// observe thêm một lần đo. Phần thêm là hiệu hai cỡ, nhưng không bao giờ ít hơn số byte chính tiến trình
// này đã ghi giữa hai lần đo: lô chưa đủ bản sao lúc đo trước đã nằm trong cỡ của lần đó mà offset thì
// thuộc lần này, nên hiệu thiếu đúng phần đó. Khi Kafka vừa xoá đoạn cũ (offset đầu nhảy), hay leader
// đổi, thì hiệu còn trừ cả phần bị xoá; lúc ấy lấy thêm một sàn nữa: số bản ghi mới nhân cỡ bản ghi lớn
// nhất gần đây. Đoán dư chỉ làm dừng sớm; đoán thiếu là để Kafka xoá phần chưa đọc.
//
// Lần đo đầu tiên sau khi khởi động lại nối vào trí nhớ của tiến trình trước. Quãng giữa có thể dài, và sàn "byte tự ghi" chỉ biết tới lúc lưu, nên phần Kafka đã xoá
// trong quãng đó được cộng trả vào hiệu hai cỡ. Kafka đã xoá quá cả chỗ nhớ tới thì trí nhớ không còn nói gì về phần đang nằm trên đĩa.
func (b *backlog) observe(r reading) {
	added := r.end - b.last.end
	forgotten := b.resumed && r.start > b.last.end
	if !b.seen || added < 0 || forgotten { // lần đầu; hoặc offset lùi, tức mọi điều đã nhớ không còn đúng
		*b = backlog{last: r, seen: true, origin: r.end, rates: []float64{perRecord(r.size, r.end-r.start)}}
		return
	}
	grown := r.size - b.last.size
	if b.resumed {
		grown += b.below(r.start)
		b.resumed = false
	}
	// Cỡ và offset đầu được hỏi ở hai lúc khác nhau, nên một lần xoá có thể hiện ra ở offset đầu trước,
	// rồi lần đo sau mới hiện ra ở cỡ. Vì vậy lần đo ngay sau một lần xoá cũng không tin hiệu.
	cut := r.start != b.last.start || r.leader != b.last.leader
	unsure := cut || b.cut || grown < 0
	if added == 0 {
		// Không có bản ghi mới thì không có mẫu. Cỡ tăng mà offset cuối chưa kịp thấy thì để dành: giữ
		// nguyên mốc cũ, lần sau cả phần đó vào chung một mẫu.
		if unsure {
			b.last.start, b.last.size, b.last.leader, b.cut = r.start, r.size, r.leader, cut
		}
		return
	}
	bytes := max(grown, r.written-b.last.written)
	if unsure {
		guess := int64(math.Ceil(slices.Max(b.rates) * float64(added)))
		bytes = min(max(bytes, guess), r.size)
	} else {
		if len(b.rates) == rateWindow {
			b.rates = slices.Delete(b.rates, 0, 1)
		}
		b.rates = append(b.rates, perRecord(grown, added))
	}
	b.last, b.cut = r, cut
	b.samples = append(b.samples, sample{end: r.end, bytes: bytes})
	if len(b.samples) > maxSamples {
		b.samples = halve(b.samples)
	}
}

// unreadPart là phần chưa đọc của một partition, theo lần đo cuối.
type unreadPart struct {
	bytes int64 // làm tròn lên
	// records là số bản ghi chưa đọc nằm trong phần đầu, nơi chỉ biết tổng cỡ; 0 là không có, và bytes đếm
	// được trọn bằng mẫu. Khác 0 thì bytes gồm share, một phép chia đều, và sự thật có thể tới head.
	records     int64
	share, head int64
}

// atLeast sửa phép chia đều khi biết bản ghi gần đây nặng trung bình rate byte. Phần chưa đọc là phần mới
// nhất của phần đầu, nên nó giống bản ghi gần đây hơn là giống trung bình của cả phần đầu; chia đều mà bản
// ghi đang to dần thì đoán thiếu nhiều lần. Chỉ sửa lên, và không vượt cỡ phần đầu.
func (u unreadPart) atLeast(rate float64) int64 {
	guess := min(int64(rate*float64(u.records)), u.head)
	return u.bytes + max(0, guess-u.share)
}

// unread tính phần từ offset read trở đi, và bỏ những mẫu đã đọc hết. Mẫu chứa read tính cả, nên kết quả
// làm tròn lên. read nằm trong phần đầu thì chỗ đó phải chia đều theo số bản ghi. Chỉ gọi sau observe.
func (b *backlog) unread(read int64) unreadPart {
	read = max(read, b.last.start) // phần dưới offset đầu đã bị xoá, không ai đọc được nữa
	for len(b.samples) > 0 && b.samples[0].end <= read {
		b.origin = b.samples[0].end
		b.samples = b.samples[1:]
	}
	var tail int64
	for _, s := range b.samples {
		tail += s.bytes
	}
	if read >= b.origin {
		return unreadPart{bytes: min(tail, b.last.size)}
	}
	u := unreadPart{records: b.origin - read, head: max(0, b.last.size-tail)}
	u.share = min(u.head, int64(math.Ceil(perRecord(u.head, b.origin-b.last.start)*float64(u.records))))
	u.bytes = min(tail+u.share, b.last.size)
	return u
}

// below là số byte đã nhớ nằm dưới offset at. Mẫu chứa at tính cả. Trong phần đầu thì phải chia đều. Chỉ gọi sau lần đo đầu tiên.
func (b *backlog) below(at int64) int64 {
	if at <= b.last.start {
		return 0
	}
	var all, above int64
	from := b.origin
	for _, s := range b.samples {
		all += s.bytes
		if from >= at {
			above += s.bytes
		}
		from = s.end
	}
	if at >= b.origin {
		return max(0, b.last.size-above)
	}
	head := max(0, b.last.size-all)
	return min(head, int64(math.Ceil(perRecord(head, b.origin-b.last.start)*float64(at-b.last.start))))
}

// perRecord là cỡ trung bình một bản ghi; không có bản ghi nào thì 0.
func perRecord(bytes, records int64) float64 {
	if records <= 0 {
		return 0
	}
	return float64(bytes) / float64(records)
}

// halve gộp từng cặp mẫu kề nhau tại chỗ, nên tổng số byte không đổi và số mẫu còn một nửa. Mẫu lẻ cuối
// cùng, là mẫu mới nhất, giữ nguyên.
func halve(s []sample) []sample {
	n := 0
	for i := 0; i < len(s); i += 2 {
		merged := s[i]
		if i+1 < len(s) {
			merged = sample{end: s[i+1].end, bytes: s[i].bytes + s[i+1].bytes}
		}
		s[n] = merged
		n++
	}
	return s[:n]
}
