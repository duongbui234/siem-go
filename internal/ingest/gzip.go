package ingest

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

var (
	// errDecompressedTooLarge báo thân sau giải nén quá maxBodyBytes.
	errDecompressedTooLarge = errors.New("decompressed body too large")
	// errCorruptGzip báo thân khai gzip mà hỏng, cụt hay sai CRC. Cố ý không bọc lỗi của compress/gzip: lỗi này đi vào
	// log, và câu của flate chép vị trí trong dữ liệu của người gửi.
	errCorruptGzip = errors.New("corrupt gzip body")
)

// gzipEncoded đọc Content-Encoding của một yêu cầu (LLD 10 mục 3.8): không có hay chỉ "identity" là thân thường; đúng
// một "gzip" hay "x-gzip" là thân nén; mọi thứ khác, kể cả hai tầng nén, là 415. Chặt ở đây rẻ hơn đoán: hai tầng nén
// là cách nhân tỉ lệ bom lên, và không bên gửi log nào cần nó.
func gzipEncoded(h http.Header) (bool, *refusal) {
	values := h.Values("Content-Encoding")
	if len(values) == 1 && (strings.EqualFold(values[0], "gzip") || strings.EqualFold(values[0], "x-gzip")) {
		return true, nil
	}
	for _, v := range values {
		if !strings.EqualFold(v, "identity") {
			return false, refuse(kindUnsupportedEncoding)
		}
	}
	return false, nil
}

// inflater giữ gzip.Reader cùng nguồn đọc của nó để dùng lại: mỗi lần dựng mới là một cửa sổ 32 KiB và bảng Huffman,
// trả lại cho GC ở mỗi lô của một collector.
type inflater struct {
	src bytes.Reader
	zr  gzip.Reader
}

// inflaters là kho inflater dùng lại. Mỗi goroutine lấy một cái, trả lại khi xong.
var inflaters = sync.Pool{New: func() any { return new(inflater) }}

// inflate giải nén body, một luồng gzip (một hay nhiều member nối nhau, RFC 1952), tối đa maxBodyBytes. Trả
// errDecompressedTooLarge ngay khi vượt trần, không giải nốt, nên một quả bom 4 GB tốn đúng 4 MiB + 1 byte đầu ra;
// errCorruptGzip khi luồng hỏng, cụt, sai CRC hay còn rác phía sau. Không trả byte nào khi lỗi. Dung lượng của kết quả
// là bộ nhớ thật mà nó giữ, nên người gọi tính theo cap. Dùng đồng thời được.
func inflate(body []byte) ([]byte, error) {
	z := inflaters.Get().(*inflater) //nolint:forcetypeassert // pool chỉ chứa *inflater
	defer func() {
		z.src.Reset(nil) // thả thân nén: pool không được giữ nó sống
		inflaters.Put(z)
	}()
	z.src.Reset(body)
	if err := z.zr.Reset(&z.src); err != nil {
		return nil, errCorruptGzip
	}
	// Bốn byte cuối của gzip là cỡ sau giải nén (ISIZE). Người gửi khai được bất cứ số gì, nên nó chỉ là gợi ý để cấp
	// phát một lần, đã chặn ở trần; thân đúng thì không phải nới lần nào.
	hint := 64 << 10
	if len(body) >= 4 {
		hint = int(binary.LittleEndian.Uint32(body[len(body)-4:])) //nolint:gosec // G115: chỉ là gợi ý cỡ, chặn ngay sau đây
	}
	out := make([]byte, 0, min(hint, maxBodyBytes)+1) // +1: chỗ cho lần đọc trả EOF, và cho byte vượt trần
	for {
		if len(out) == cap(out) {
			grown := make([]byte, len(out), min(max(2*cap(out), 64<<10), maxBodyBytes+1))
			copy(grown, out)
			out = grown
		}
		n, err := z.zr.Read(out[len(out):cap(out)])
		out = out[:len(out)+n]
		switch {
		case len(out) > maxBodyBytes:
			return nil, errDecompressedTooLarge
		case errors.Is(err, io.EOF):
			return out, nil
		case err != nil:
			return nil, errCorruptGzip
		}
	}
}
