package ingest

import "bytes"

// line là một bản ghi tách từ thân yêu cầu: một dòng có nội dung, hay một phần tử của mảng JSON.
type line struct {
	// no là vị trí trong thân, đếm từ 0: số thứ tự dòng, tính cả dòng trống, hay chỉ số trong mảng.
	// Nó vào event_id, nên gửi lại cùng thân thì ra cùng mã (INV-11).
	no uint64
	// data trỏ vào thân, không sao chép. Với dòng thì không gồm "\n" và một "\r" đứng cuối; với
	// phần tử mảng thì đúng các byte của giá trị.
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
