package decl

import (
	"strings"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
)

// kind là kiểu của một trường đích, để kiểu sai là lỗi biên dịch chứ không phải giá trị rỗng lúc chạy.
type kind int

const (
	kindText kind = iota + 1
	kindUint
	kindIP   // chữ đã qua as: ip
	kindTime // mili giây epoch, đã qua as: time
	kindPort // số 16 bit, đã qua as: port
	kindCode // mã trả lời, số 16 bit, qua as: int; hơn thế thì kho từ chối cả dòng
	kindLong // số 64 bit, qua as: int
)

// value là giá trị đã đổi kiểu, chờ ghi vào sự kiện.
type value struct {
	text string
	num  uint64
}

// target là một trường OCSF mà parser được ghi. Đây là danh sách đóng: trường hệ thống (metadata.uid, siem.*) không có
// trong đó nên tệp parser không chạm được (T-19).
type target struct {
	kind kind
	set  func(ev *ocsf.Event, v value)
}

// unmappedPrefix là tiền tố của trường tự đặt tên, giữ phần chưa có chỗ trong OCSF.
const unmappedPrefix = "unmapped."

// targets là mọi trường cố định. Đối tượng con chỉ được tạo khi có trường của nó được ghi, nên sự kiện không mang đối
// tượng rỗng.
var targets = map[string]target{
	"status_id":       {kindUint, func(ev *ocsf.Event, v value) { ev.StatusID = uint32(v.num) }},   //nolint:gosec // G115: Compile đã chặn số quá 32 bit
	"severity_id":     {kindUint, func(ev *ocsf.Event, v value) { ev.SeverityID = uint32(v.num) }}, //nolint:gosec // G115: như trên
	"time":            {kindTime, func(ev *ocsf.Event, v value) { ev.Time = int64(v.num) }},        //nolint:gosec // G115: mili giây epoch dương
	"auth_protocol":   {kindText, func(ev *ocsf.Event, v value) { ev.AuthProtocol = v.text }},
	"user.name":       {kindText, func(ev *ocsf.Event, v value) { ev.User = &ocsf.User{Name: v.text} }},
	"src_endpoint.ip": {kindIP, func(ev *ocsf.Event, v value) { srcEndpoint(ev).IP = v.text }},
	"src_endpoint.port": {kindPort, func(ev *ocsf.Event, v value) {
		srcEndpoint(ev).Port = uint32(v.num) //nolint:gosec // G115: Compile chặn mọi giá trị quá 16 bit
	}},
	"src_endpoint.hostname": {kindText, func(ev *ocsf.Event, v value) { srcEndpoint(ev).Hostname = v.text }},
	"dst_endpoint.ip":       {kindIP, func(ev *ocsf.Event, v value) { dstEndpoint(ev).IP = v.text }},
	"dst_endpoint.port": {kindPort, func(ev *ocsf.Event, v value) {
		dstEndpoint(ev).Port = uint32(v.num) //nolint:gosec // G115: như src_endpoint.port
	}},
	"dst_endpoint.hostname": {kindText, func(ev *ocsf.Event, v value) { dstEndpoint(ev).Hostname = v.text }},
	"device.hostname":       {kindText, func(ev *ocsf.Event, v value) { ev.Device = &ocsf.Device{Hostname: v.text} }},
	"service.name":          {kindText, func(ev *ocsf.Event, v value) { ev.Service = &ocsf.Service{Name: v.text} }},
	"metadata.product.name": {kindText, func(ev *ocsf.Event, v value) { ev.Metadata.Product = &ocsf.Product{Name: v.text} }},
	"process.cmd_line":      {kindText, func(ev *ocsf.Event, v value) { ev.Process = &ocsf.Process{CmdLine: v.text} }},

	"http_request.http_method": {kindText, func(ev *ocsf.Event, v value) { httpRequest(ev).Method = v.text }},
	"http_request.url.url_string": {kindText, func(ev *ocsf.Event, v value) {
		httpRequest(ev).URL = &ocsf.URL{URLString: v.text}
	}},
	"http_request.version":    {kindText, func(ev *ocsf.Event, v value) { httpRequest(ev).Version = v.text }},
	"http_request.referrer":   {kindText, func(ev *ocsf.Event, v value) { httpRequest(ev).Referrer = v.text }},
	"http_request.user_agent": {kindText, func(ev *ocsf.Event, v value) { httpRequest(ev).UserAgent = v.text }},
	"http_response.code": {kindCode, func(ev *ocsf.Event, v value) {
		httpResponse(ev).Code = uint32(v.num) //nolint:gosec // G115: Compile chặn mọi giá trị quá 16 bit
	}},
	"http_response.body_length": {kindLong, func(ev *ocsf.Event, v value) { httpResponse(ev).BodyLength = v.num }},
}

// httpRequest trả http_request của ev, tạo nó ở lần ghi đầu.
func httpRequest(ev *ocsf.Event) *ocsf.HTTPRequest {
	if ev.HTTPRequest == nil {
		ev.HTTPRequest = &ocsf.HTTPRequest{}
	}
	return ev.HTTPRequest
}

// httpResponse trả http_response của ev, tạo nó ở lần ghi đầu.
func httpResponse(ev *ocsf.Event) *ocsf.HTTPResponse {
	if ev.HTTPResponse == nil {
		ev.HTTPResponse = &ocsf.HTTPResponse{}
	}
	return ev.HTTPResponse
}

// srcEndpoint trả src_endpoint của ev, tạo nó ở lần ghi đầu.
func srcEndpoint(ev *ocsf.Event) *ocsf.Endpoint {
	if ev.SrcEndpoint == nil {
		ev.SrcEndpoint = &ocsf.Endpoint{}
	}
	return ev.SrcEndpoint
}

// dstEndpoint trả dst_endpoint của ev, tạo nó ở lần ghi đầu.
func dstEndpoint(ev *ocsf.Event) *ocsf.Endpoint {
	if ev.DstEndpoint == nil {
		ev.DstEndpoint = &ocsf.Endpoint{}
	}
	return ev.DstEndpoint
}

// targetFor tìm trường đích theo tên, kể cả unmapped.<tên>. unmapped.siem và unmapped.siem.* bị từ chối: đó là chỗ của
// Normalizer (T-19).
func targetFor(name string) (target, bool) {
	if t, ok := targets[name]; ok {
		return t, true
	}
	key, ok := strings.CutPrefix(name, unmappedPrefix)
	if !ok || key == "" || key == "siem" || strings.HasPrefix(key, "siem.") {
		return target{}, false
	}
	return target{kindText, func(ev *ocsf.Event, v value) {
		if ev.Unmapped == nil {
			ev.Unmapped = map[string]string{}
		}
		ev.Unmapped[key] = v.text
	}}, true
}
