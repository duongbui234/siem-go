package chquery

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
)

// JoinOCSF trả sự kiện OCSF đầy đủ từ ba cột của một dòng: ocsf_json, thêm raw_data (chuỗi) từ
// cột raw_data và unmapped (đối tượng) từ cột unmapped_json. Kho giữ ba phần riêng để dòng gốc chỉ
// nằm một lần; mọi bên đọc cần sự kiện đầy đủ (API, xuất dữ liệu) đi qua hàm này.
//
// Byte không phải UTF-8 trong rawData thành U+FFFD vì JSON không chở được; bản đúng từng byte luôn
// ở cột raw_data. rawData hay unmappedJSON rỗng thì không thêm khoá tương ứng. Khoá của kết quả
// xếp theo bảng chữ cái; số giữ nguyên chữ số vì giá trị được chép nguyên dạng JSON, không đổi qua
// float64. Lỗi khi ocsfJSON không phải đối tượng JSON hay unmappedJSON không phải JSON: dữ liệu
// trong kho bị hỏng. An toàn khi gọi đồng thời.
func JoinOCSF(ocsfJSON, rawData, unmappedJSON []byte) ([]byte, error) {
	var event map[string]json.RawMessage
	if err := json.Unmarshal(ocsfJSON, &event); err != nil {
		return nil, fmt.Errorf("decode ocsf_json: %w", err)
	}
	if event == nil { // JSON null
		return nil, fmt.Errorf("decode ocsf_json: not an object")
	}
	if len(rawData) > 0 {
		raw, err := encodeJSON(string(rawData))
		if err != nil {
			return nil, fmt.Errorf("encode raw_data: %w", err)
		}
		event["raw_data"] = raw
	}
	if len(unmappedJSON) > 0 {
		event["unmapped"] = unmappedJSON
	}
	out, err := encodeJSON(event)
	if err != nil {
		return nil, fmt.Errorf("encode ocsf event: %w", err)
	}
	return out, nil
}

// encodeJSON mã hoá v mà không thoát < > &, như Normalizer ghi ocsf_json: dòng syslog bắt đầu bằng
// "<PRI>", thoát HTML làm người đọc không nhận ra dòng gốc.
func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// IPText đổi giá trị của cột IPv6 (src_ip, dst_ip) thành chữ cho người đọc: "::" là không có địa
// chỉ nên trả rỗng; địa chỉ IPv4 nằm trong cột dạng ::ffff:203.0.113.9 trả "203.0.113.9"; còn lại
// là dạng IPv6 rút gọn. Địa chỉ 0.0.0.0 thật vẫn hiện, vì trong cột nó là ::ffff:0.0.0.0.
func IPText(ip netip.Addr) string {
	if !ip.IsValid() || ip == netip.IPv6Unspecified() {
		return ""
	}
	return ip.Unmap().String()
}
