package ingest

// Policy là những gì cửa nhận biết về cách đối xử với từng nguồn; app nối nó vào bản chụp nguồn và số bản đang sống, vì
// ingest không đọc PostgreSQL (F-20, INV-15). Trường nil có nghĩa ở dưới: quên nối thì chặt hơn, không bao giờ thành vô
// hạn. Mọi hàm được gọi ở mỗi yêu cầu và mỗi bản ghi, từ nhiều goroutine, nên không được chặn.
type Policy struct {
	// Live là số bản ingest đang sống, chia hạn mức của họ cửa HTTP (ADR-0068). nil là 1.
	Live func() int
	// ByteLimit là hạn mức của nguồn, byte mỗi giây sau giải nén. nil, hay trả số không dương, là DefaultByteLimit.
	ByteLimit func(sourceID string) int64
	// Recycle là có được đóng êm kết nối syslog của nguồn khi nó tới tuổi không. nil là có.
	Recycle func(sourceID string) bool
}

// DefaultByteLimit là hạn mức của nguồn không khai số nào: 2 MB mỗi giây (ADR-0068).
const DefaultByteLimit = 2_000_000

// limit trả hạn mức của nguồn, luôn dương.
func (p Policy) limit(sourceID string) int64 {
	if p.ByteLimit != nil {
		if n := p.ByteLimit(sourceID); n > 0 {
			return n
		}
	}
	return DefaultByteLimit
}
