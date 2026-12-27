# ADR-0047. Chuyện mới trên một cảnh báo đã có người xử lý thì phải có người thấy lại

- **Trạng thái:** Đề xuất. Mục 1 và 2 đã chốt (G3A-7, G3A-16, ddevtk, 27/12/2026); mục 3 đang hỏi ở G3A-20; văn bản này chờ duyệt ở G3A-22
- **Ngày:** 27/12/2026
- **Người quyết định:** ddevtk
- **Thay thế:** không. Bổ sung ADR-0034, mục "Từ lần khớp tới cảnh báo"

## Bối cảnh và vấn đề

ADR-0034 nói tín hiệu tới trong thời gian nguội thì nhập vào cảnh báo cũ. Nó không nói gì khi cảnh báo cũ đó đã có người nhận hay đã đóng. Ba ca đều kết thúc bằng một chuyện mới mà không ai thấy:

```text
C1: luật do-mat-khau, 45.9.1.2, nguồn bastion, im tới 10:06

ca 1   09:20  đóng C1, "đúng là tấn công"
       09:40  45.9.1.2 thử thêm 200 lần     → chỉ làm tăng số đếm của một cảnh báo đã đóng
ca 2   09:10  truc-1, chỉ xem được bastion, nhận C1
       09:15  45.9.1.2 đánh sang web        → C1 có nguồn {bastion, web}: biến khỏi màn hình của truc-1,
                                              vẫn ghi "đã nhận", nên không ai khác nhận
ca 3   09:20  truc-1 đóng C1, "báo nhầm"
       09:40  45.9.1.2 đánh sang web        → im: người không xem được web vừa làm im cảnh báo của web
```

## Yếu tố quyết định

- INV-05, NFR-13: chạy lại không ra cảnh báo thứ hai; mỗi đợt một cảnh báo.
- INV-06: phần không ai canh thì phải thấy được.
- Ca nano số 16: không ai đọc được dữ liệu của nguồn mình bị cấm.
- G3A-5: không ai tạo được điểm mù ở chỗ mình không thấy.

## Phương án đã cân nhắc

1. Hành động của người giới hạn sự im lặng: kết luận và danh sách nguồn quyết chuyện mới có phải báo lại không.
2. Luôn nhập im lặng vào cảnh báo cũ tới hết nguội.
3. Mở lại cảnh báo cũ.

## Quyết định

Chọn **phương án 1**, gồm ba quy tắc.

### 1. Đóng "đúng là tấn công" thì hết nguội (G3A-7)

Cửa sổ **bắt đầu từ lúc đóng trở đi** không nhập vào cảnh báo đó nữa mà ra cảnh báo mới, có thời gian nguội của riêng nó. Đóng "báo nhầm" hay "vô hại" thì vẫn im tới hết nguội. Cảnh báo đã đóng không bao giờ tự mở lại.

### 2. Cảnh báo đã nhận mà thêm nguồn thì quay về "mới" (G3A-16)

- Vẫn phải xem được **mọi** nguồn của cảnh báo thì mới thấy nó. `truc-1` không thấy C1 nữa, nhưng người khác thấy nó đang chờ nhận, kèm dòng "thêm nguồn web, trước đó `truc-1` đã nhận".
- Xảy ra trong đúng câu lệnh thêm nguồn, và chỉ khi danh sách nguồn thật sự dài ra. Chạy lại cửa sổ đó thì không có gì đổi (INV-05).
- Áp cho mọi cảnh báo đã nhận, không xét người nhận có xem được nguồn mới hay không: `jobs` không đọc được bảng vai trò (ADR-0046).
- **Gửi một tin** ra các kênh, vì tin lúc tạo đã gửi từ lâu và người nhận cũ không còn thấy. Mỗi nguồn thêm vào tối đa một tin.

### 3. Kết luận chỉ làm im những nguồn có lúc đóng (đang hỏi, G3A-20)

Đóng "báo nhầm" hay "vô hại" ghi lại danh sách nguồn lúc đó. Cửa sổ bắt đầu từ lúc đóng trở đi mà có nguồn **ngoài** danh sách thì ra cảnh báo mới. Nguồn cũ vẫn im.

### Tóm tắt

| Cảnh báo đang | Cùng nguồn | Có nguồn mới |
|---|---|---|
| Mới | Tăng số đếm | Tăng số đếm, thêm nguồn |
| Đã nhận | Tăng số đếm | Thêm nguồn, quay về "mới", một tin |
| Đã đóng, đúng là tấn công | Cảnh báo mới | Cảnh báo mới |
| Đã đóng, báo nhầm hay vô hại | Im tới hết nguội | Cảnh báo mới (quy tắc 3) |

Cửa sổ đã bắt đầu **trước** lúc đóng thì luôn nhập vào cảnh báo cũ, kể cả khi nó có nguồn mới: phần lớn nó là chuyện người đóng đã xem.

### Hệ quả

- Tốt: chặn chưa ăn thì biết ngay, không phải chờ hết giờ nguội.
- Tốt: cảnh báo không bao giờ đứng ở "đã nhận" mà người nhận không còn thấy nó.
- **Xấu: đợt mới ngắn hơn một bước, ngay sau lúc đóng, vẫn nhập vào cảnh báo cũ.** Bước nửa cửa sổ của luật 5 phút là 2 phút 30.
- **Xấu: người xem được mọi nguồn cũng thấy cảnh báo mình đã nhận quay về "mới"**, tối đa một lần cho mỗi nguồn thêm vào.
- Xấu: "trạng thái chỉ đi tới" của LLD 04 hết đúng; API và mọi câu đếm theo trạng thái phải chịu được chiều lùi này.
- Xấu: một IP bị báo nhầm mà chạm nhiều nguồn thì mỗi nguồn mới một cảnh báo. Muốn im hẳn thì tạo ngoại lệ, có lý do và hạn.

### Xác nhận

- `TestCooldown_ClosedTruePositive_NewAlert`, `TestCooldown_ClosedFalsePositive_Silent`: với đồng hồ giả, cửa sổ trước, vắt qua và sau lúc đóng.
- `TestAlert_NewSourceReturnsToNew_Nano16`: đã nhận, thêm nguồn, quay về "mới" với đúng một tin; chạy lại cùng cửa sổ thì không đổi gì.
- `TestCooldown_ClosedFalsePositive_NewSourceAlerts`: ca 3 ra đúng một cảnh báo mới.
- `TestAlert_CloseRacesNewSource_INV05`: đóng và thêm nguồn cùng lúc, lặp 1.000 lần; không lần nào mất nguồn mới mà không có cảnh báo hay trạng thái "mới".

## Ưu nhược của từng phương án

### Hành động của người giới hạn sự im lặng

- Ưu: mọi chuyện mới đều có người thấy; người đóng nói rõ mình đã xem tới đâu.
- Nhược: ba quy tắc phải nhớ thay vì một.

### Luôn im tới hết nguội

- Ưu: ít cảnh báo nhất, một quy tắc.
- Nhược: số tăng trên một cảnh báo đã đóng thì không ai nhìn. Người bị giới hạn nguồn làm im được chỗ họ không thấy.

### Mở lại cảnh báo cũ

- Ưu: mọi thứ ở một chỗ.
- Nhược: kết luận vừa ghi mất nghĩa, và số liệu "bao nhiêu cảnh báo đã xử lý" chạy lùi.

## Thông tin thêm

- [Kế hoạch 3A mục 3A.5](../ke-hoach/giai-doan-3a.md), [LLD 04 mục 3.4](../thiet-ke/04-truy-van-canh-bao-luat.md).
- Cột mới, khoá của tin và cách so nguồn chốt ở LLD của 3A.5.
