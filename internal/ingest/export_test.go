package ingest

// SetSyslogLimit hạ trần số kết nối của cửa syslog cho bài tích hợp, để thử trần mà không mở hơn một
// nghìn kết nối. Gọi trước Run; không an toàn khi Run đã chạy. Tệp _test.go nên không vào bản build.
func (g *Gateway) SetSyslogLimit(n int) { g.syslogLimit = n }
