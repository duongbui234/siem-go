// Package csvrec đọc một dòng CSV (như filterlog của pfSense) thành danh sách trường cho parser khai báo (LLD 13 mục
// 3.1). Dòng do người ngoài viết.
package csvrec

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// errBad là lỗi của một dòng không phải đúng một bản ghi CSV trong trần. Nó không bọc lỗi của encoding/csv để không chữ
// nào của dòng đi theo (T-17).
var errBad = fmt.Errorf("%w: not one CSV record within the limits", parsers.ErrSyntax)

// Read thêm vào dst từng ô của bản ghi CSV trong data. Ô thứ i mang tên columns[i]; ô không có tên khai mang "c<vị trí>",
// đếm từ 1 theo cả dòng, nên ô thứ 17 luôn là c17 dù tệp parser khai mấy cột đầu. Số ô thay đổi được giữa các dòng; dấu
// nháy lẻ giữa ô được nhận nguyên (LazyQuotes).
//
// Lỗi bọc parsers.ErrSyntax khi dòng rỗng, có hơn một bản ghi, hay hơn parsers.MaxFields ô. Không sửa và không giữ data;
// dùng được từ nhiều goroutine với các dst khác nhau.
func Read(data []byte, columns []string, dst *parsers.Fields) error {
	// encoding/csv dựng cả bản ghi rồi mới đếm được số ô. Một dòng toàn dấu phẩy cấp phát theo độ dài dòng (tuyến tính,
	// có trần 256 KiB) rồi bị từ chối; không đếm dấu phẩy trước, vì dấu phẩy trong ô bọc ngoặc là chữ.
	r := csv.NewReader(bytes.NewReader(data))
	r.LazyQuotes, r.FieldsPerRecord = true, -1
	record, err := r.Read()
	if err != nil || len(record) > parsers.MaxFields {
		return errBad
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		return errBad
	}
	for i, value := range record {
		name := "c" + strconv.Itoa(i+1)
		if i < len(columns) {
			name = columns[i]
		}
		if err := dst.Add(name, value); err != nil {
			return err
		}
	}
	return nil
}
