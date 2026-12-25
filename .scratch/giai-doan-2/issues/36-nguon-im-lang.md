# 36: Nguồn im lặng

**Status:** ready-for-agent
**Loại:** feat
**Khu vực:** monitor, normalize, siemctl
**Thiết kế:** mục 3.6 của [LLD 06](../../../docs/thiet-ke/06-bao-dong-va-thong-bao.md)
**Bài học:** `docs/bai-hoc/giai-doan-2/36-con-tro-va-rong.md`, `*time.Duration` để phân biệt "không canh" với "0 phút"

**What to build:** Nguồn ngừng gửi thì có một tin trong 10 phút, gửi lại thì tự đóng. `siemctl source health` cho thấy từng nguồn im lâu nhất bao lâu, hỏng bao nhiêu, và gợi ý ngưỡng.

**Blocked by:** 35 (Chưa vào kho, sắp đầy, chạy trễ)

**Kiểm nhanh:** dừng `loggen` của lab, một tin trong 10 phút

- [ ] `TestSilence_OneNotice_NFR27`; `TestSilence_RestartKeepsState`
- [ ] `TestSilence_StoreDownIsNotSilence`: kho chết thì không nguồn nào bị báo oan
- [ ] Từ 4 nguồn cùng im thì gom một; nguồn chưa gửi lần nào hay đã thu hồi token thì không canh
- [ ] `siemctl source update -silent-after`; rỗng là không canh, và `source health` nói rõ
- [ ] `TestParseErrors_LabelsAreBounded_T17`; giá của câu hỏi trên kho 90 ngày, đo và ghi vào LLD

## Comments
