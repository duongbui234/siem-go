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
	kindHash // 64 chữ hex thường của một SHA-256, đã qua as: sha256
)

// value là giá trị đã đổi kiểu, chờ ghi vào sự kiện. skip nói phép đổi không tìm thấy gì để ghi và đó không phải lỗi
// (as: sha256, ADR-0064): bước bỏ trường, phần còn lại của dòng đọc tiếp.
type value struct {
	text string
	num  uint64
	skip bool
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
		// Cổng 0 là "không có" (Windows ghi thế cho đăng nhập tại chỗ): bỏ qua, để không dựng một đối tượng rỗng.
		if v.num != 0 {
			srcEndpoint(ev).Port = uint32(v.num) //nolint:gosec // G115: Compile chặn mọi giá trị quá 16 bit
		}
	}},
	"src_endpoint.hostname": {kindText, func(ev *ocsf.Event, v value) { srcEndpoint(ev).Hostname = v.text }},
	"dst_endpoint.ip":       {kindIP, func(ev *ocsf.Event, v value) { dstEndpoint(ev).IP = v.text }},
	"dst_endpoint.port": {kindPort, func(ev *ocsf.Event, v value) {
		if v.num != 0 {
			dstEndpoint(ev).Port = uint32(v.num) //nolint:gosec // G115: như src_endpoint.port
		}
	}},
	"dst_endpoint.hostname": {kindText, func(ev *ocsf.Event, v value) { dstEndpoint(ev).Hostname = v.text }},
	"device.hostname":       {kindText, func(ev *ocsf.Event, v value) { ev.Device = &ocsf.Device{Hostname: v.text} }},
	"service.name":          {kindText, func(ev *ocsf.Event, v value) { ev.Service = &ocsf.Service{Name: v.text} }},
	"metadata.product.name": {kindText, func(ev *ocsf.Event, v value) { ev.Metadata.Product = &ocsf.Product{Name: v.text} }},
	"log_name":              {kindText, func(ev *ocsf.Event, v value) { ev.LogName = v.text }},
	"process.cmd_line":      {kindText, func(ev *ocsf.Event, v value) { process(ev).CmdLine = v.text }},
	"process.name":          {kindText, func(ev *ocsf.Event, v value) { process(ev).Name = v.text }},
	"process.pid": {kindUint, func(ev *ocsf.Event, v value) {
		process(ev).PID = uint32(v.num) //nolint:gosec // G115: Compile chặn số quá 32 bit
	}},
	"process.file.path": {kindText, func(ev *ocsf.Event, v value) { fileAt(&process(ev).File).Path = v.text }},
	"process.file.hashes.sha256": {kindHash, func(ev *ocsf.Event, v value) {
		fileAt(&process(ev).File).Hashes = ocsf.SHA256(v.text)
	}},
	"actor.process.name": {kindText, func(ev *ocsf.Event, v value) { actorProcess(ev).Name = v.text }},
	"actor.process.pid": {kindUint, func(ev *ocsf.Event, v value) {
		actorProcess(ev).PID = uint32(v.num) //nolint:gosec // G115: như process.pid
	}},
	"actor.process.file.path":       {kindText, func(ev *ocsf.Event, v value) { fileAt(&actorProcess(ev).File).Path = v.text }},
	"file.name":                     {kindText, func(ev *ocsf.Event, v value) { file(ev).Name = v.text }},
	"file.path":                     {kindText, func(ev *ocsf.Event, v value) { file(ev).Path = v.text }},
	"file.hashes.sha256":            {kindHash, func(ev *ocsf.Event, v value) { file(ev).Hashes = ocsf.SHA256(v.text) }},
	"reg_value.path":                {kindText, func(ev *ocsf.Event, v value) { regValue(ev).Path = v.text }},
	"reg_value.name":                {kindText, func(ev *ocsf.Event, v value) { regValue(ev).Name = v.text }},
	"reg_value.data":                {kindText, func(ev *ocsf.Event, v value) { regValue(ev).Data = v.text }},
	"query.hostname":                {kindText, func(ev *ocsf.Event, v value) { ev.Query = &ocsf.DNSQuery{Hostname: v.text} }},
	"connection_info.protocol_name": {kindText, func(ev *ocsf.Event, v value) { connection(ev).ProtocolName = v.text }},
	"connection_info.direction_id": {kindUint, func(ev *ocsf.Event, v value) {
		connection(ev).DirectionID = uint32(v.num) //nolint:gosec // G115: Compile đã chặn số quá 32 bit
	}},
	"process.parent_process.name": {kindText, func(ev *ocsf.Event, v value) { parentProcess(ev).Name = v.text }},
	"process.parent_process.pid": {kindUint, func(ev *ocsf.Event, v value) {
		parentProcess(ev).PID = uint32(v.num) //nolint:gosec // G115: như process.pid
	}},
	"process.parent_process.file.path": {kindText, func(ev *ocsf.Event, v value) {
		fileAt(&parentProcess(ev).File).Path = v.text
	}},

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

// process trả process của ev, tạo nó ở lần ghi đầu.
func process(ev *ocsf.Event) *ocsf.Process {
	if ev.Process == nil {
		ev.Process = &ocsf.Process{}
	}
	return ev.Process
}

// parentProcess trả process.parent_process của ev, tạo cả hai tầng ở lần ghi đầu.
func parentProcess(ev *ocsf.Event) *ocsf.Process {
	p := process(ev)
	if p.ParentProcess == nil {
		p.ParentProcess = &ocsf.Process{}
	}
	return p.ParentProcess
}

// actorProcess trả actor.process của ev, tạo cả hai tầng ở lần ghi đầu.
func actorProcess(ev *ocsf.Event) *ocsf.Process {
	if ev.Actor == nil {
		ev.Actor = &ocsf.Actor{Process: &ocsf.Process{}}
	}
	return ev.Actor.Process
}

// file trả file của ev, tạo nó ở lần ghi đầu.
func file(ev *ocsf.Event) *ocsf.File { return fileAt(&ev.File) }

// fileAt trả đối tượng file mà *f trỏ tới, tạo nó ở lần ghi đầu. Mọi trường của một file đi qua đây: gán cả struct thì
// đường dẫn và băm của cùng một tiến trình xoá lẫn nhau, tuỳ thứ tự trong tệp parser.
func fileAt(f **ocsf.File) *ocsf.File {
	if *f == nil {
		*f = &ocsf.File{}
	}
	return *f
}

// regValue trả reg_value của ev, tạo nó ở lần ghi đầu.
func regValue(ev *ocsf.Event) *ocsf.RegValue {
	if ev.RegValue == nil {
		ev.RegValue = &ocsf.RegValue{}
	}
	return ev.RegValue
}

// connection trả connection_info của ev, tạo nó ở lần ghi đầu.
func connection(ev *ocsf.Event) *ocsf.ConnectionInfo {
	if ev.ConnectionInfo == nil {
		ev.ConnectionInfo = &ocsf.ConnectionInfo{}
	}
	return ev.ConnectionInfo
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
