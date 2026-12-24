package ingest

import "bytes"

// line là một dòng có nội dung của thân yêu cầu.
type line struct {
	// no là vị trí của dòng trong thân, đếm từ 0, tính cả dòng trống. Nó vào event_id, nên gửi lại
	// cùng thân thì ra cùng mã (INV-11).
	no uint64
	// data không gồm "\n" và một "\r" đứng cuối; trỏ vào thân, không sao chép.
	data []byte
}

// splitLines tách thân theo "\n" (LLD 03 mục 3.8). Dòng chỉ có khoảng trắng bị bỏ nhưng vẫn chiếm
// một số. ok = false khi có hơn limit dòng có nội dung, và khi đó không trả dòng nào: lô được nhận
// hết hoặc không nhận gì (ADR-0029).
//
// Tự cắt bằng bytes.Cut chứ không dùng bytes.Split: Split cấp một slice cho mọi "\n", tức 4 triệu
// phần tử cho một thân 4 MiB toàn xuống dòng, trước khi kịp xét trần.
func splitLines(body []byte, limit int) (lines []line, ok bool) {
	for no := uint64(0); len(body) > 0; no++ {
		var data []byte
		data, body, _ = bytes.Cut(body, []byte{'\n'})
		data = bytes.TrimSuffix(data, []byte{'\r'})
		if len(bytes.TrimSpace(data)) == 0 {
			continue
		}
		if len(lines) == limit {
			return nil, false
		}
		lines = append(lines, line{no: no, data: data})
	}
	return lines, true
}
