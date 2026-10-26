# Kế hoạch săn: Kế hoạch săn CVE-2021-26855

- **Plan ID:** `hp-cve-2021-26855-a0966f7c` · vòng 1
- **Tạo lúc:** 2026-10-26T03:23:03Z · model `?` · PEAK Assistant: không
- **plan_digest:** `ecf9a9cd46f38eb595be407b0407726f` · **core_digest:** `7020961b4669026b2389518502548d49` (core_digest không đổi dù dùng model nào; plan_digest phải được chép vào kết quả khi gửi lại)
- **Quy trình thực hiện từng bước:** xem `RUNBOOK.md`. Công cụ chỉ đề xuất; mọi cổng duyệt do người quyết định.
- **Phạm vi của bản kế hoạch này:** chỉ giai đoạn **Prepare**. Không truy cập hệ thống nội bộ, không chạy PoC; các truy vấn dưới đây do đội Execute chạy trên dữ liệu của họ.

## Giả thuyết

Giả sử PoC công khai của CVE-2021-26855 được dùng để tấn công hệ thống của chúng ta; kiểm tra xem hệ thống có dấu hiệu bị khai thác không.

## Tình báo đầu vào

- **CVE:** CVE-2021-26855 · mức CRITICAL (9.1) · **CISA KEV: đã bị khai thác ngoài thực tế**
- **Mô tả:** Microsoft Exchange Server Remote Code Execution Vulnerability
- **PoC:** [zhzyker/vulmap](https://github.com/zhzyker/vulmap) · 3,515 sao
- **PoC:** [Flangvik/SharpProxyLogon](https://github.com/Flangvik/SharpProxyLogon) · 247 sao
- **PoC:** [herwonowr/exprolog](https://github.com/herwonowr/exprolog) · 185 sao

## Hệ thống nào có thể bị ảnh hưởng

- **Sản phẩm:** microsoft:exchange_server
- **Phiên bản:** microsoft:exchange_server 2013; microsoft:exchange_server 2016; microsoft:exchange_server 2019
- **Điều kiện để khai thác được:** Hệ thống chạy sản phẩm và phiên bản bị ảnh hưởng nêu trên, và dịch vụ có thể được kẻ tấn công truy cập tới.
- **Không áp dụng nếu:** Sản phẩm không có trong hệ thống, đã vá lên phiên bản không bị ảnh hưởng, hoặc dịch vụ không thể truy cập từ nguồn tấn công.

## Các giai đoạn tấn công

### S3 — Dấu hiệu thành công và hậu khai thác

*Giai đoạn:* `execution` · ATT&CK: T1059, T1071, T1505.003 · *ý nghĩa:* dấu hiệu thành công / hậu khai thác

Dịch vụ bị khai thác kết nối ra ngoài (DNS/HTTP tới tên miền out-of-band), tạo tiến trình con bất thường hoặc có tệp thực thi mới (webshell). Mọi kết quả khớp cần người săn xem ngay.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| oast_domain | `ceye.io` | có trong PoC |
| file_name | `SharpProxyLogon.exe` | có trong PoC |
| command | `curl` | có trong PoC |
| command | `whoami` | có trong PoC |
| command | `cmd /c` | có trong PoC |

**S3-Q1** — Truy vấn DNS tới tên miền out-of-band trong PoC (xác nhận khai thác) (nguồn `dns`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_DNS}} earliest={{EARLIEST}} latest={{LATEST}} query="*ceye.io*" | stats count by src, query | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, query, count
Hoạt động hợp lệ có thể khớp: Công cụ kiểm thử an ninh hợp lệ của tổ chức dùng cùng dịch vụ out-of-band.

**S3-Q2** — Kết nối HTTP(S) đi ra tới tên miền out-of-band trong PoC (nguồn `proxy`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_PROXY}} earliest={{EARLIEST}} latest={{LATEST}} url="*ceye.io*" | stats count by src, dest, url | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, url, count
Hoạt động hợp lệ có thể khớp: Công cụ kiểm thử an ninh hợp lệ của tổ chức dùng cùng dịch vụ out-of-band.

**S3-Q3** — Tệp thực thi do PoC tạo xuất hiện trên máy chủ (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} file_name="SharpProxyLogon.exe" | stats count by dest, user, file_path, file_name | head {{MAX_ROWS}}
```
Trường kỳ vọng: dest, user, file_path, file_name, count
Hoạt động hợp lệ có thể khớp: Quản trị viên hoặc bản cài đặt hợp lệ tạo tệp trùng tên.

**S3-Q4** — Tiến trình con bất thường của dịch vụ bị tấn công (IIS / .NET) (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} parent_process_name IN ("w3wp.exe","w3wp") process_name IN ("curl","whoami","cmd","sh","bash","dash","zsh","cmd.exe","powershell.exe","pwsh.exe","wget","nc","ncat") | stats count min(_time) as first_seen max(_time) as last_seen by dest, user, parent_process_name, process_name, process | head {{MAX_ROWS}}
```
Trường kỳ vọng: dest, user, parent_process_name, process_name, process, count
Hoạt động hợp lệ có thể khớp: Quản trị viên hoặc tác vụ bảo trì mở shell từ dịch vụ; so với tiến trình cha và thời điểm. Họ tiến trình cha suy ra từ tên sản phẩm trong CVE: kiểm tra đúng tên tiến trình ở môi trường của bạn.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → chuyển IR — Có dấu hiệu khai thác thành công: dừng mở rộng, chuyển IR kèm bằng chứng.
- khi không có kết quả → tiếp tục — Không thấy trong dữ liệu đã quét; vẫn phải xét độ phủ nguồn.

## Kiểm tra độ phủ nguồn (chạy trước)

Kết quả rỗng chỉ có ý nghĩa khi nguồn có dữ liệu trong cửa sổ.

**C-dns** — Kiểm tra nguồn 'dns' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_DNS}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-endpoint** — Kiểm tra nguồn 'endpoint' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-proxy** — Kiểm tra nguồn 'proxy' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_PROXY}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

## Giới hạn và điểm dừng toàn kế hoạch

- Cửa sổ: 14d gần nhất
- Tối đa 30 truy vấn · 200 dòng/truy vấn · 300s/truy vấn · 3600s tổng · 3 vòng · chỉ đọc
- Chỉ chạy truy vấn đọc (search); không ghi, không xoá, không gọi lệnh ngoài, không truy vấn con.
- Mọi truy vấn phải có chỉ mục cụ thể và cửa sổ thời gian rõ ràng; không bao giờ index=* và không bao giờ thiếu earliest/latest.
- Có sự kiện ở giai đoạn 'impact' (lõi): dừng mở rộng và báo người phụ trách IR ngay kèm bằng chứng; người quyết định có mở sự cố hay không.
- Kết quả rỗng chỉ có nghĩa là không thấy trong dữ liệu và cửa sổ đã quét; nguồn không có dữ liệu thì dừng giai đoạn và bổ sung telemetry.
- Gợi ý của LLM (origin llm) chỉ chạy nếu người duyệt chấp nhận, và không bao giờ dùng để leo thang.
- Dừng sau 3 vòng hoặc khi vòng mới không còn dấu vết mới để pivot.

## Cách xác minh kết quả

- **Chuyển IR** khi: một truy vấn của giai đoạn 'impact' trả về ít nhất một sự kiện.
- **Chấp nhận (không có bằng chứng)** khi: mọi truy vấn phát hiện đã chạy (status ok, không bị cắt), mọi truy vấn độ phủ đều có dữ liệu và không giai đoạn nào có sự kiện.
- **Chạy lại có pivot** khi: có sự kiện ở giai đoạn context/indicator hoặc kết quả bị cắt: pivot theo các giá trị quan sát được.
- **Bổ sung dữ liệu** khi: truy vấn độ phủ không có dữ liệu ở một nguồn mà kế hoạch cần.
- Gửi kết quả theo `result.schema.json`; chạy `verify` để nhận quyết định và (nếu cần) kế hoạch vòng kế tiếp.

## Việc con người phải tự làm (công cụ không tự suy ra được)

- Phần lõi KHÔNG có giai đoạn S1 (thăm dò): PoC đã đọc không có User-Agent hay đường dẫn đủ cụ thể; bỏ qua nhiễu quét nền là chấp nhận được.
- Phần lõi KHÔNG có giai đoạn S2 (nỗ lực khai thác): PoC đã đọc không có chuỗi payload, tham số hay header đủ cụ thể. Việc phát hiện nỗ lực khai thác chưa được phủ: người săn đọc advisory của hãng và bổ sung dấu hiệu (ví dụ đường dẫn, header hoặc cookie đặc trưng) rồi đưa qua bước duyệt (R0).

## Đã loại bỏ / ghi chú của bộ kiểm tra

- note: bỏ http_path '/all': đoạn đường dẫn quá chung, truy vấn sẽ khớp rất nhiều yêu cầu hợp lệ
- note: bỏ file_name 'svchost.exe': tệp hệ thống có trên mọi máy, tìm theo tên sẽ chỉ ra nhiễu

> Kế hoạch là gợi ý hỗ trợ quyết định; người săn mối đe dọa quyết định cuối cùng.
