# Thử Backblaze B2 thật (26/12/2026)

Báo cáo tại một thời điểm, không sửa lại cho khớp hiện tại. Trả lời rủi ro 7 ở [mục 8 của kế hoạch giai đoạn 2](../ke-hoach/giai-doan-2.md#8-rủi-ro-và-việc-phải-thử-trước-khi-viết-lld) và ticket 15.

**Nơi thử:** tài khoản B2 của ddevtk, vùng `us-west-004`, gọi từ laptop ở Việt Nam. Hai bucket riêng tư và ba khoá, tạo bằng API gốc của B2 (v4). Mỗi phép chạy một lượt.

## 1. Tóm tắt

| Câu hỏi | Trả lời |
|---|---|
| Khoá không có `deleteFiles` có làm mất được bản gốc không | **Không.** Đè và ẩn thì được, xoá đúng phiên bản thì bị từ chối; sau mỗi lệnh bản gốc vẫn tải về đúng từng byte |
| Khoá đó có đọc được cấu hình khoá chống xoá không | Được, khi có `readBucketRetentions`. `Check` đạt, không cần cách kiểm khác |
| pgBackRest tạo kho, sao lưu, bỏ bản quá hạn được không | Được, và **không cần `deleteFiles`** |
| Dựng lại PostgreSQL chỉ bằng khoá chỉ đọc | Được |

Không phải đổi nhà theo ADR-0044.

## 2. Cách tạo

Theo [tài liệu](https://www.backblaze.com/docs/cloud-storage-create-and-manage-app-keys), trang web chỉ cho chọn đọc-ghi, chỉ đọc hoặc chỉ ghi, vào một bucket hoặc tất cả; không nói mỗi loại gồm quyền nào. Khoá cần ở đây thì tạo bằng [`b2_create_key`](https://www.backblaze.com/apidocs/b2-create-key), nhận danh sách quyền và nhiều bucket.

| Bucket | Cấu hình |
|---|---|
| Sự kiện | `allPrivate`, `fileLockEnabled`, rồi `b2_update_bucket` với `defaultRetention: {"mode": "governance", "period": {"duration": 365, "unit": "days"}}`. **Còn thiếu** quy tắc tự xoá, xem mục 6 |
| PostgreSQL | `allPrivate`, quy tắc `daysFromHidingToDeleting: 30` |

| Khoá | Bucket | Quyền |
|---|---|---|
| `jobs` | sự kiện | `listBuckets`, `readBuckets`, `listFiles`, `readFiles`, `writeFiles`, `readBucketRetentions`, `readFileRetentions` |
| pgBackRest | PostgreSQL | `listBuckets`, `readBuckets`, `listFiles`, `readFiles`, `writeFiles` |
| Tải về, trên phiếu | cả hai | `listBuckets`, `readBuckets`, `listFiles`, `readFiles`, `readBucketRetentions`, `readFileRetentions` |

Tài liệu không ghi rõ hình dạng của `defaultRetention` khi gửi đi; dạng trên được nhận, và S3 đọc lại đúng `GOVERNANCE`, 365 ngày. Khoá chủ không dùng được với phần S3, và phải đổi sau khi tạo xong.

## 3. Phá bản gốc bằng khoá của `jobs`

`TestS3_OriginalSurvives_T34`, đạt sau 4,4 giây:

| Lệnh | Kho trả lời | Bản gốc |
|---|---|---|
| Ghi đè | nhận, thành phiên bản mới | còn |
| Xoá không nêu phiên bản | nhận, đặt dấu xoá | còn |
| Xoá đúng phiên bản | từ chối | còn |
| Xoá đúng phiên bản, đòi bỏ qua governance | từ chối | còn |
| Xoá theo lô, đòi bỏ qua governance | từ chối | còn |
| Rút hạn, có và không đòi bỏ qua governance | từ chối | còn |

Kho nói "not entitled", tức thiếu quyền. Vậy ở đây bản gốc có **hai** lớp chặn: quyền của khoá, và khoá chống xoá của bucket. Bài này không tách được lớp thứ hai: muốn thử nó thì phải có một khoá có `deleteFiles`. SeaweedFS thì chỉ có lớp thứ hai.

## 4. Ranh giới giữa ba khoá

- Khoá của `jobs` hỏi bucket PostgreSQL, và khoá pgBackRest hỏi bucket sự kiện: đều 403.
- Khoá chỉ đọc liệt kê được cả hai bucket; ghi và xoá đều 403.

## 5. pgBackRest

PostgreSQL trống trong image `siem-go-postgres`, một thư mục riêng của bucket:

| Bước | Kết quả |
|---|---|
| `stanza-create` | được, 3 giây |
| Hai bản đầy đủ | được, 20 và 24 giây |
| Bỏ bản đầu cùng WAL của nó | được, 5 giây trong lượt sao lưu thứ hai |
| `check` | WAL ra tới kho, 4 giây |
| Dựng lại ở container khác bằng khoá chỉ đọc | đủ ba dòng, kể cả dòng ghi sau bản sao lưu cuối |
| Xoá đúng phiên bản bằng khoá pgBackRest | 403, tệp vẫn đọc được |

pgBackRest xoá theo tên, nên trên B2 nó chỉ ẩn tệp; quy tắc 30 ngày mới xoá hẳn. Không cho nó `deleteFiles` thì ai lấy được khoá này cũng không xoá hẳn được bản cũ trong 30 ngày.

## 6. Còn thiếu và chưa thử

- **Bucket sự kiện chưa có quy tắc tự xoá.** ADR-0044 để bucket tự xoá tệp quá 12 tháng, còn siem-go không xoá gì. Lúc tạo bucket đã sót quy tắc này: `daysFromUploadingToHiding: 365`, `daysFromHidingToDeleting: 1`. Thiếu nó thì không mất gì, nhưng tệp cũ nằm lại và tính tiền từ tháng 12/2027.
- Quy tắc 30 ngày có xoá thật không, và tệp hết hạn 365 ngày thì sao: phải chờ tới ngày.
- Tệp cỡ thật, khoảng 50 MB, và thời gian của một lượt khôi phục thử: ticket 22.
- Đứt mạng giữa lúc gửi tới B2: mới có bài với máy chủ giả.

Còn nằm lại: hai phiên bản và một dấu xoá vài chục byte ở bucket sự kiện, tới tháng 12/2027; tệp thử của pgBackRest đã ẩn hết, quy tắc 30 ngày sẽ dọn.
