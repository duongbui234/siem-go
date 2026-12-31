package query

import "slices"

// Field là một trường của sự kiện mà câu truy vấn nói tới được, hoặc cột đếm của stats. Là số chứ
// không phải chuỗi để kho và bộ tính tra bằng switch hay mảng, và không có cách nào tạo ra một trường
// không tồn tại từ chữ người dùng gõ mà không qua bảng này.
type Field uint8

// Các trường của một sự kiện, theo bảng ở LLD 04 mục 3.1. Thêm một trường là thêm một dòng ở đây, ở
// bảng fields, ở bộ tính và ở bộ dịch sang ClickHouse; test so hai đường bắt chỗ quên.
const (
	FieldClassUID Field = iota + 1
	FieldCategoryUID
	FieldActivityID
	FieldTypeUID
	FieldSeverityID
	FieldStatusID
	FieldTruncated
	FieldTimeSuspect
	FieldOriginalSize
	FieldSrcPort
	FieldDstPort
	FieldSrcIP
	FieldDstIP
	// Tám trường GeoIP (LLD 11d mục 3.4): normalizer tra lúc chuẩn hoá. Toạ độ không phải trường của câu.
	FieldSrcCountry
	FieldSrcCity
	FieldSrcASN
	FieldSrcASName
	FieldDstCountry
	FieldDstCity
	FieldDstASN
	FieldDstASName
	FieldUserName
	FieldDeviceHostname
	FieldProcessName
	FieldProcessCmdLine
	FieldSourceID
	FieldParser
	FieldParseError
	FieldRawData
	FieldEventID
	FieldHTTPURL
	FieldHTTPStatus
	// FieldDNSQuery là tên miền đã hỏi của sự kiện DNS; câu gọi nó là query.hostname (ADR-0057), ioc cũng đọc nó.
	FieldDNSQuery
	// FieldFileSHA256 là SHA-256 của tệp trong sự kiện; câu gọi nó là file.hashes.sha256 (ADR-0061, ADR-0064).
	FieldFileSHA256
	// FieldCount là cột đếm của stats. Chỉ có trong where đứng sau stats, và tên nó do câu đặt.
	FieldCount
	// FieldUnmapped là cột của kho mà câu không gọi tên được: trường unmapped.<khoá> đọc đối tượng JSON thô này. Đứng
	// sau FieldCount để Fields() không kể nó.
	FieldUnmapped
	// NumFields là số ô của Row.Values.
	NumFields
)

// FieldTime là giờ của sự kiện, đọc từ Row.Time: chỉ biểu thức của eval và của hàm gọi tên nó ("time"). Bộ lọc không
// so được với nó; khoảng thời gian viết bằng earliest=, latest=. Không có ô trong Row.Values.
const FieldTime Field = 63

// FieldExtra mở đầu các trường động: FieldExtra+i là Plan.Extra[i], đến từ unmapped hay do câu tạo (eval, rex, stats).
// Kho không có cột cho chúng.
const FieldExtra Field = 64

// Kind là kiểu của một trường, quyết định hằng nào so được với nó.
type Kind uint8

// Bốn kiểu trường.
const (
	KindNumber  Kind = iota + 1 // số; hằng phải là số (hoặc "" với trường thiếu được)
	KindIP                      // địa chỉ IP; chỉ so bằng và khác
	KindString                  // chữ; so bằng gập A–Z, so thứ tự khi cả hai vế là số
	KindEventID                 // 32 ký tự hex; chỉ so bằng và khác
)

// fieldInfo là một dòng của bảng trường.
type fieldInfo struct {
	name        string
	kind        Kind
	zeroMissing bool // giá trị 0 nghĩa là không có (cổng, cỡ gốc)
}

// fields là bảng trường, chỉ số là Field.
var fields = [...]fieldInfo{
	FieldClassUID:       {"class_uid", KindNumber, false},
	FieldCategoryUID:    {"category_uid", KindNumber, false},
	FieldActivityID:     {"activity_id", KindNumber, false},
	FieldTypeUID:        {"type_uid", KindNumber, false},
	FieldSeverityID:     {"severity_id", KindNumber, false},
	FieldStatusID:       {"status_id", KindNumber, false},
	FieldTruncated:      {"truncated", KindNumber, false},
	FieldTimeSuspect:    {"time_suspect", KindNumber, false},
	FieldOriginalSize:   {"original_size", KindNumber, true},
	FieldSrcPort:        {"src_endpoint.port", KindNumber, true},
	FieldDstPort:        {"dst_endpoint.port", KindNumber, true},
	FieldSrcIP:          {"src_endpoint.ip", KindIP, false},
	FieldDstIP:          {"dst_endpoint.ip", KindIP, false},
	FieldSrcCountry:     {"src_endpoint.location.country", KindString, false},
	FieldSrcCity:        {"src_endpoint.location.city", KindString, false},
	FieldSrcASN:         {"src_endpoint.autonomous_system.number", KindNumber, true},
	FieldSrcASName:      {"src_endpoint.autonomous_system.name", KindString, false},
	FieldDstCountry:     {"dst_endpoint.location.country", KindString, false},
	FieldDstCity:        {"dst_endpoint.location.city", KindString, false},
	FieldDstASN:         {"dst_endpoint.autonomous_system.number", KindNumber, true},
	FieldDstASName:      {"dst_endpoint.autonomous_system.name", KindString, false},
	FieldUserName:       {"user.name", KindString, false},
	FieldDeviceHostname: {"device.hostname", KindString, false},
	FieldProcessName:    {"process.name", KindString, false},
	FieldProcessCmdLine: {"process.cmd_line", KindString, false},
	FieldSourceID:       {"source_id", KindString, false},
	FieldParser:         {"parser", KindString, false},
	FieldParseError:     {"parse_error", KindString, false},
	FieldRawData:        {"raw_data", KindString, false},
	FieldEventID:        {"event_id", KindEventID, false},
	FieldHTTPURL:        {"http_request.url.url_string", KindString, false},
	FieldHTTPStatus:     {"http_response.code", KindNumber, true},
	FieldDNSQuery:       {"query.hostname", KindString, false},
	FieldFileSHA256:     {"file.hashes.sha256", KindString, false},
	FieldCount:          {"count", KindNumber, false},
	FieldUnmapped:       {"unmapped_json", KindString, false},
}

// String trả tên trường như người viết câu gõ. FieldCount trả "count"; tên thật của cột đếm nằm ở
// Stats.As.
func (f Field) String() string {
	if f == FieldTime {
		return "time"
	}
	if int(f) >= len(fields) || f == 0 {
		return "?"
	}
	return fields[f].name
}

// Kind trả kiểu của trường; 0 với giá trị không có trong bảng. Trường động là chữ.
func (f Field) Kind() Kind {
	if f >= FieldExtra {
		return KindString
	}
	if int(f) >= len(fields) {
		return 0
	}
	return fields[f].kind
}

// IsGeo báo trường lấy từ GeoIP: nước, thành phố, nhà mạng của hai đầu (LLD 11d mục 3.4).
func (f Field) IsGeo() bool { return f >= FieldSrcCountry && f <= FieldDstASName }

// ReadsGeo báo câu đọc một trường GeoIP: ở điều kiện, ở một lệnh, ở khoá gom hay phép đếm của stats, hay ở cột in ra.
// Trang web dùng nó để ghi công nguồn dữ liệu vị trí cạnh kết quả. Hàm thuần.
//
// fieldsOf chỉ biết điều kiện và các lệnh; cột in ra, khoá gom và trường của phép đếm do từng bộ chạy tự thêm, nên ở đây
// cũng phải thêm chúng.
func (p *Plan) ReadsGeo() bool {
	var base []Field
	for _, c := range p.cols {
		base = append(base, c.f)
	}
	if p.Stats != nil {
		base = append(base, p.Stats.By...)
		for _, a := range p.Stats.Aggs {
			base = append(base, a.Field)
		}
	}
	return slices.ContainsFunc(fieldsOf(p, base), Field.IsGeo)
}

// ZeroIsMissing báo trường mà 0 nghĩa là sự kiện không có giá trị: cổng, mã trả lời HTTP và original_size.
func (f Field) ZeroIsMissing() bool { return int(f) < len(fields) && fields[f].zeroMissing }

// Fields trả mọi trường của sự kiện (không gồm cột đếm), theo thứ tự khai. Kho dùng nó để kiểm mỗi
// trường đều có cột; test dùng nó để sinh câu ngẫu nhiên.
func Fields() []Field {
	out := make([]Field, 0, FieldCount-1)
	for f := FieldClassUID; f < FieldCount; f++ {
		out = append(out, f)
	}
	return out
}

// KindOf trả kiểu của trường sự kiện tên name, hay 0 khi không có trường đó.
func KindOf(name string) Kind {
	f, ok := fieldByName(name)
	if !ok {
		return 0
	}
	return f.Kind()
}

// FieldByName tra một tên trường của sự kiện, cho nơi ngoài gói đọc tên người viết gõ (khoá entity của luật).
func FieldByName(name string) (Field, bool) { return fieldByName(name) }

// fieldByName tra một tên trường của sự kiện. Phân biệt hoa thường: tên trường luôn viết thường.
func fieldByName(name string) (Field, bool) {
	for f := FieldClassUID; f < FieldCount; f++ {
		if fields[f].name == name {
			return f, true
		}
	}
	return 0, false
}
