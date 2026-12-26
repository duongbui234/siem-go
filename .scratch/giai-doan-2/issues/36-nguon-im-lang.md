# 36: Nguồn im lặng

**Status:** done
**Loại:** feat
**Khu vực:** monitor, normalize, siemctl
**Thiết kế:** mục 3.6 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/36-con-tro-va-rong.md`, `*time.Duration` để phân biệt "không canh" với "0 phút"

**What to build:** Nguồn ngừng gửi thì có một tin trong 10 phút, gửi lại thì tự đóng. `siemctl source health` cho thấy từng nguồn im lâu nhất bao lâu, hỏng bao nhiêu, và gợi ý ngưỡng.

**Blocked by:** 35 (Chưa vào kho, sắp đầy, chạy trễ)

**Kiểm nhanh:** dừng `loggen` của lab, một tin trong 10 phút

- [x] `TestSilence_OneNotice_NFR27`; `TestSilence_RestartKeepsState`
- [x] `TestSilence_StoreDownIsNotSilence`: kho chết thì không nguồn nào bị báo oan
- [x] Từ 4 nguồn cùng im thì gom một; nguồn chưa gửi lần nào hay đã thu hồi token thì không canh
- [x] `siemctl source update -silent-after`; rỗng là không canh, và `source health` nói rõ
- [x] `TestParseErrors_LabelsAreBounded_T17`; giá của câu hỏi trên kho 90 ngày, đo và ghi vào LLD

## Comments

**26/12/2026, Claude:** xong. Đo thật: nguồn ngừng gửi thì sự cố mở sau 8 phút 41 giây, gửi lại thì đóng sau 1 phút, đúng một sự cố.

- `TestSilence_RestartKeepsState` là một bước trong `TestSilence_OneNotice_NFR27`: tạo lại việc giữa lúc nguồn đang im.
- Bản cài hằng ngày: nguồn `laptop-ssh` vốn cả ngày không có dòng nào, nên phải thôi canh nó ngay sau khi lên bản mới. `up.sh` tạo nguồn đó với ngưỡng trống cho bản cài mới.
- "Một tin" mới là một sự cố; tin gửi đi thật là ticket 31.

**26/12/2026, Claude, sau rà soát mã:** nguồn không bị đổ oan khi chính cửa nhận vừa từ chối: phải thông 5 phút liền rồi mới tính (LLD 06 mục 3.6).
