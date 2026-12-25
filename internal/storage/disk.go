package storage

import (
	"context"
	"fmt"
)

// diskUsage hỏi bằng hàm filesystemAvailable thay vì system.disks: bảng đó đòi cấp thêm quyền cho siem_reader. 'hot' là ổ duy nhất của chính sách siem_hot mà mọi bảng khai.
const diskUsage = `SELECT toInt64(ifNull(sum(total_bytes), 0)), toInt64(filesystemAvailable('hot')) FROM system.tables WHERE database = currentDatabase()`

// Disk trả cỡ trên đĩa của mọi bảng trong kho, sau nén, và chỗ còn trống trên ổ của chúng, byte. Cỡ chỉ gồm phần đang dùng: part cũ vừa gộp xong còn nằm trên đĩa vài phút thì đã trừ ở chỗ trống.
func (e *Events) Disk(ctx context.Context) (size, free int64, err error) {
	if err := e.each(ctx, diskUsage, nil, []any{&size, &free}, func() {}); err != nil {
		return 0, 0, fmt.Errorf("read disk usage: %w", err)
	}
	return size, free, nil
}
