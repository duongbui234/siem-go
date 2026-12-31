package match

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"time"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/query"
)

// EventRow ghi sự kiện ev vào dst thành đúng dòng mà kho sẽ đưa lên khi quét (storage.Events.Scan): matcher và câu
// tìm chạy cùng một bộ tính trên cùng một dạng chữ, nên một luật khớp ở đây thì tìm lại trong kho cũng thấy
// (INV-08). Mọi ô của dst được viết lại, kể cả bộ nhớ đệm unmapped của dòng trước.
//
// Quy tắc chép của kho: số 0 ở cổng và original_size là thiếu; địa chỉ "::" hay rỗng là thiếu; IPv4 bọc trong IPv6
// được gỡ; giờ cắt tới mili giây (cột DateTime64(3)). ev phải đã qua phép kiểm của event-sink (row.Decode): độ dài
// event_id và địa chỉ, khoảng giá trị của các số.
//
// Thêm một trường vào query mà quên ở đây thì TestEventRow_EveryField đỏ.
func EventRow(dst *query.Row, ev *eventv1.NormalizedEvent) {
	*dst = query.Row{Time: ev.GetTime().AsTime().Truncate(time.Millisecond)}
	v := &dst.Values
	number := func(f query.Field, n uint64) {
		if n != 0 || !f.ZeroIsMissing() {
			v[f] = strconv.FormatUint(n, 10)
		}
	}
	flag := func(f query.Field, on bool) {
		n := uint64(0)
		if on {
			n = 1
		}
		number(f, n)
	}
	cols := ev.GetColumns()

	number(query.FieldClassUID, uint64(ev.GetClassUid()))
	number(query.FieldCategoryUID, uint64(ev.GetCategoryUid()))
	number(query.FieldActivityID, uint64(ev.GetActivityId()))
	number(query.FieldTypeUID, ev.GetTypeUid())
	number(query.FieldSeverityID, uint64(ev.GetSeverityId()))
	number(query.FieldStatusID, uint64(ev.GetStatusId()))
	flag(query.FieldTruncated, ev.GetTruncated())
	flag(query.FieldTimeSuspect, ev.GetTimeSuspect())
	number(query.FieldOriginalSize, uint64(ev.GetOriginalSize()))
	number(query.FieldSrcPort, uint64(cols.GetSrcPort()))
	number(query.FieldDstPort, uint64(cols.GetDstPort()))
	v[query.FieldSrcIP] = address(cols.GetSrcIp())
	v[query.FieldDstIP] = address(cols.GetDstIp())
	v[query.FieldSrcCountry] = cols.GetSrcCountry()
	v[query.FieldSrcCity] = cols.GetSrcCity()
	number(query.FieldSrcASN, uint64(cols.GetSrcAsn()))
	v[query.FieldSrcASName] = cols.GetSrcAsOrg()
	v[query.FieldDstCountry] = cols.GetDstCountry()
	v[query.FieldDstCity] = cols.GetDstCity()
	number(query.FieldDstASN, uint64(cols.GetDstAsn()))
	v[query.FieldDstASName] = cols.GetDstAsOrg()
	v[query.FieldHTTPURL] = cols.GetHttpUrl()
	number(query.FieldHTTPStatus, uint64(cols.GetHttpStatus()))
	v[query.FieldUserName] = cols.GetUserName()
	v[query.FieldDeviceHostname] = cols.GetDeviceHostname()
	v[query.FieldProcessName] = cols.GetProcessName()
	v[query.FieldProcessCmdLine] = cols.GetProcessCmdLine()
	v[query.FieldSourceID] = ev.GetSourceId()
	v[query.FieldParser] = ev.GetParser()
	v[query.FieldParseError] = ev.GetParseError()
	v[query.FieldRawData] = string(ev.GetRawData())
	v[query.FieldEventID] = hex.EncodeToString(ev.GetEventId())
	v[query.FieldDNSQuery] = cols.GetDnsQuery()
	v[query.FieldFileSHA256] = cols.GetFileSha256()
	v[query.FieldUnmapped] = ev.GetUnmappedJson()
}

// address đổi 16 byte của cột địa chỉ thành chữ như kho: rỗng hay "::" là "", IPv4 bọc trong IPv6 được gỡ.
func address(b []byte) string {
	a, ok := netip.AddrFromSlice(b)
	if !ok || a == netip.IPv6Unspecified() {
		return ""
	}
	return a.Unmap().String()
}
