package kafkax

// Tên topic và nhóm đọc của một bản cài (docs/kien-truc.md). app ghép chúng một lần từ
// kafka.topic_prefix rồi truyền xuống; target không tự ghép và không có tên mặc định, nên quên
// truyền thì target không khởi động thay vì lặng lẽ đọc topic của bản cài khác.

// Names là tên thật của năm topic sau khi ghép tiền tố.
type Names struct{ IngestRaw, EventsNorm, Alert, IngestRawDLQ, EventsNormDLQ string }

// NewNames ghép tiền tố vào tên cố định của năm topic. prefix đã được config kiểm ký tự và độ dài;
// rỗng là tên gốc.
func NewNames(prefix string) Names {
	return Names{
		IngestRaw:     prefix + "ingest.raw",
		EventsNorm:    prefix + "events.norm",
		Alert:         prefix + "alert",
		IngestRawDLQ:  prefix + "ingest.raw.dlq",
		EventsNormDLQ: prefix + "events.norm.dlq",
	}
}

// Group trả tên nhóm đọc name của bản cài mang tiền tố prefix.
func Group(prefix, name string) string { return prefix + name }
