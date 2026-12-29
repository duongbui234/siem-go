package normalize

import (
	"net/netip"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/enrich"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
)

// GeoIP đưa bản chụp GeoIP đang dùng. Phải gọi đồng thời được và không chặn: nó chạy trong đường nóng, một lần cho mỗi
// sự kiện. *enrich.Snapshot thoả nó (một bản cố định).
type GeoIP interface {
	Current() *enrich.Snapshot
}

// locate ghi vị trí và nhà mạng của src_endpoint.ip và dst_endpoint.ip vào cả OCSF và cột (LLD 11d mục 4). Gọi sau
// columns, vì dùng địa chỉ đã phân tích ở đó, và trước khi ghi ocsf_json. ev và c được sửa tại chỗ.
//
// Vị trí chỉ đến từ GeoIP: hai trường của parser, nếu có, bị xoá trước, kể cả khi không nối GeoIP. Một dòng log không
// tự khai được mình ở đâu (T-19).
func (n *Normalizer) locate(ev *ocsf.Event, c *eventv1.Columns) {
	// Một bản chụp cho cả hai đầu: tệp đổi giữa chừng thì hai đầu vẫn cùng bản, và geo_version nói đúng.
	var snap *enrich.Snapshot
	if n.geo != nil {
		snap = n.geo.Current()
	}
	if info, ok := place(snap, ev.SrcEndpoint, c.GetSrcIp()); ok {
		c.SrcCountry, c.SrcCity, c.SrcAsn, c.SrcAsOrg = info.Country, info.City, info.ASN, info.ASOrg
		if info.HasPosition {
			c.SrcLat, c.SrcLon = &info.Lat, &info.Lon
		}
		c.GeoVersion = info.Version
	}
	if info, ok := place(snap, ev.DstEndpoint, c.GetDstIp()); ok {
		c.DstCountry, c.DstCity, c.DstAsn, c.DstAsOrg = info.Country, info.City, info.ASN, info.ASOrg
		if info.HasPosition {
			c.DstLat, c.DstLon = &info.Lat, &info.Lon
		}
		c.GeoVersion = info.Version
	}
}

// place tra địa chỉ ip (16 byte, hay rỗng) trong snap rồi ghi kết quả vào e. ok=false khi không có gì để ghi; snap và e
// được nil.
func place(snap *enrich.Snapshot, e *ocsf.Endpoint, ip []byte) (enrich.Info, bool) {
	if e == nil {
		return enrich.Info{}, false
	}
	e.Location, e.AutonomousSystem = nil, nil
	if len(ip) != 16 {
		return enrich.Info{}, false
	}
	info, ok := snap.Lookup(netip.AddrFrom16([16]byte(ip)).Unmap())
	if !ok {
		return enrich.Info{}, false
	}
	if info.Country != "" || info.City != "" || info.HasPosition {
		e.Location = &ocsf.Location{City: info.City, Country: info.Country}
		if info.HasPosition {
			e.Location.Lat, e.Location.Long = &info.Lat, &info.Lon
		}
	}
	if info.ASN != 0 || info.ASOrg != "" {
		e.AutonomousSystem = &ocsf.AutonomousSystem{Number: info.ASN, Name: info.ASOrg}
	}
	return info, true
}
