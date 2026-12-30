package query

import (
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Chạy bộ lọc của một câu trên một sự kiện viết tay, cho khoá "tests" của tệp luật và về sau cho ngoại lệ (LLD 09 mục
// 3.1). Đây là chính hàm match mà lần chạy thật dùng để lọc, nên "khớp thử" và "khớp thật" không thể lệch nhau; phần
// riêng ở đây chỉ là viết giá trị của người gõ thành đúng dạng kho đưa lên.

// MatchEvent báo sự kiện có các trường trong event có qua bộ lọc của p không. Khoá là tên trường như trong câu (cả
// "unmapped.<khoá>"), giá trị là chữ; trường không khai là thiếu. Bộ lọc, rồi các "eval" và "where" đứng trước stats được
// xét theo thứ tự viết; không xét stats hay where sau stats. Lỗi khi tên trường lạ hay giá trị không đúng kiểu của trường;
// lỗi không chép giá trị. Không I/O, gọi đồng thời được.
func (p *Plan) MatchEvent(event map[string]string) (bool, error) {
	if p.unbound {
		return false, errUnbound
	}
	row := &Row{env: &env{}}
	custom := map[string]string{}
	// Xếp tên để lỗi của một sự kiện sai nhiều chỗ luôn nêu cùng một chỗ.
	for _, name := range slices.Sorted(maps.Keys(event)) {
		if key, ok := strings.CutPrefix(name, unmappedPrefix); ok && key != "" {
			custom[name] = event[name]
			continue
		}
		f, ok := fieldByName(name)
		if !ok {
			return false, fmt.Errorf("unknown field %q", name)
		}
		v, err := stored(f, event[name])
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		row.Values[f] = v
	}
	row.extra = make([][]string, len(p.Extra))
	for i, name := range p.Extra {
		if v := custom[name]; v != "" {
			row.extra[i] = []string{v}
		}
	}
	return match(p.Filter, row) && keeps(p.Pre, row, nil), nil
}

// stored viết chữ v của trường f đúng như kho đưa lên trong Row.Values (xem Row): số viết thập phân, địa chỉ theo
// netip sau khi gỡ IPv4-mapped, event_id 32 hex chữ thường; giá trị "không có" (cổng 0, địa chỉ "::") thành "".
func stored(f Field, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch f.Kind() {
	case KindNumber:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", errors.New("must be a whole number")
		}
		if n == 0 && f.ZeroIsMissing() {
			return "", nil
		}
		return strconv.FormatInt(n, 10), nil
	case KindIP:
		a, err := netip.ParseAddr(v)
		if err != nil {
			return "", errors.New("must be an IP address")
		}
		if a == netip.IPv6Unspecified() {
			return "", nil
		}
		return a.Unmap().String(), nil
	case KindEventID:
		raw, err := hex.DecodeString(v)
		if err != nil || len(raw) != 16 {
			return "", errors.New("must be 32 hex characters")
		}
		return strings.ToLower(v), nil
	case KindString:
	}
	return v, nil
}
