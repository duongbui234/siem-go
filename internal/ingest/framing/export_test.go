package framing

// KeptBuffer là keptBuffer, cho test ở gói framing_test.
const KeptBuffer = keptBuffer

// BufferCap trả sức chứa bộ đệm khung Reader đang giữ. Chỉ có trong bản build của test: phần còn
// lại của chương trình không được dựa vào cách Reader giữ bộ nhớ.
func (r *Reader) BufferCap() int { return cap(r.buf) }
