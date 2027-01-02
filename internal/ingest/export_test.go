package ingest

// SetSyslogLimit hạ trần số kết nối của cửa syslog cho bài tích hợp, để thử trần mà không mở hơn một
// nghìn kết nối. Gọi trước Run; không an toàn khi Run đã chạy. Tệp _test.go nên không vào bản build.
func (g *Gateway) SetSyslogLimit(n int) { g.syslogLimit = n }

// SetUDPReceiveBuffer đổi bộ đệm nhận xin cho cổng UDP (và ngưỡng cảnh báo), để thử cảnh báo mà không phải đổi
// net.core.rmem_max của máy. Gọi trước Run. Tệp _test.go nên không vào bản build.
func (g *Gateway) SetUDPReceiveBuffer(n int) { g.udpBuffer = n }

// Pending cho bài thử đọc số bản ghi đang chờ Kafka, và số byte của chúng.
func (g *Gateway) Pending() (records int, bytes int64) { return g.pub.Pending() }
