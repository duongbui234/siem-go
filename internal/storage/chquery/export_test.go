package chquery

// ClientError mở hàm phân loại lỗi cho test bảng mã: không có cách nào bắt máy chủ thật trả đủ
// mọi mã (quorum, Keeper, hết đĩa).
var ClientError = clientError

// StoreUp mở cách đổi lỗi thành trạng thái kho, cùng lý do.
var StoreUp = storeUp
