# Kế hoạch săn: Kế hoạch săn CVE-2021-41773

- **Plan ID:** `hp-cve-2021-41773-9c580a1a` · vòng 1
- **Tạo lúc:** 2026-10-26T03:23:02Z · model `deepseek-flash` · PEAK Assistant: không
- **plan_digest:** `7995011b9938320d088803aee04e5465` · **core_digest:** `221b79a47028f7de019df16fb0892102` (core_digest không đổi dù dùng model nào; plan_digest phải được chép vào kết quả khi gửi lại)
- **Quy trình thực hiện từng bước:** xem `RUNBOOK.md`. Công cụ chỉ đề xuất; mọi cổng duyệt do người quyết định.
- **Phạm vi của bản kế hoạch này:** chỉ giai đoạn **Prepare**. Không truy cập hệ thống nội bộ, không chạy PoC; các truy vấn dưới đây do đội Execute chạy trên dữ liệu của họ.

## Giả thuyết

Giả sử PoC công khai của CVE-2021-41773 được dùng để tấn công hệ thống của chúng ta; kiểm tra xem hệ thống có dấu hiệu bị khai thác không.

## Tình báo đầu vào

- **CVE:** CVE-2021-41773 · mức CRITICAL (9.8) · **CISA KEV: đã bị khai thác ngoài thực tế**
- **Mô tả:** A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. An attacker could use a path traversal attack to map URLs to files outside the directories configured by Alias-like directives. If files outside of these directories are not protected by the usual default configuration "require all denied", these requests can succeed. If CGI scripts are also enabled for these aliased pathes, this could allow for remote code execution. This issue is known to be exploited in the wild. This issue only affects Apache 2.4.49 and not earlier versions. The fix in Apache HTTP Server 
- **PoC:** [blasty/CVE-2021-41773](https://github.com/blasty/CVE-2021-41773) · 211 sao
- **PoC:** [inbug-team/CVE-2021-41773_CVE-2021-42013](https://github.com/inbug-team/CVE-2021-41773_CVE-2021-42013) · 147 sao
- **PoC:** [thehackersbrain/CVE-2021-41773](https://github.com/thehackersbrain/CVE-2021-41773) · 114 sao

## Hệ thống nào có thể bị ảnh hưởng

- **Sản phẩm:** apache:http_server; fedoraproject:fedora; netapp:cloud_backup; oracle:instantis_enterprisetrack
- **Phiên bản:** apache:http_server 2.4.49; fedoraproject:fedora 34; fedoraproject:fedora 35; oracle:instantis_enterprisetrack 17.1; oracle:instantis_enterprisetrack 17.2; oracle:instantis_enterprisetrack 17.3; netapp:cloud_backup all versions
- **Điều kiện để khai thác được:** Hệ thống chạy sản phẩm và phiên bản bị ảnh hưởng nêu trên, và dịch vụ có thể được kẻ tấn công truy cập tới.
- **Không áp dụng nếu:** Sản phẩm không có trong hệ thống, đã vá lên phiên bản không bị ảnh hưởng, hoặc dịch vụ không thể truy cập từ nguồn tấn công.

## Các giai đoạn tấn công

### S2 — Gửi payload khai thác

*Giai đoạn:* `initial_access` · ATT&CK: T1190 · *ý nghĩa:* dấu hiệu nỗ lực khai thác

Yêu cầu chứa chuỗi payload, tham số hoặc header đặc trưng của PoC. Chứng minh có nỗ lực khai thác, chưa chứng minh thành công.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| http_path | `/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/bin/sh` | có trong PoC |

**S2-Q1** — Yêu cầu chứa chuỗi payload / tham số / header đặc trưng của PoC (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} _raw="*/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/%2e%2e/bin/sh*" | stats count by src, dest, uri_path | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, uri_path, count
Hoạt động hợp lệ có thể khớp: Nhật ký truy cập web thường không ghi thân POST và hầu hết header: kết quả rỗng ở đây KHÔNG loại trừ khai thác qua các kênh đó. Công cụ quét an ninh hợp lệ của tổ chức cũng có thể gửi cùng chuỗi.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

### S3 — Dấu hiệu thành công và hậu khai thác

*Giai đoạn:* `execution` · ATT&CK: T1059, T1071, T1505.003 · *ý nghĩa:* dấu hiệu thành công / hậu khai thác · chạy sau S2

Dịch vụ bị khai thác kết nối ra ngoài (DNS/HTTP tới tên miền out-of-band), tạo tiến trình con bất thường hoặc có tệp thực thi mới (webshell). Mọi kết quả khớp cần người săn xem ngay.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| command | `curl` | có trong PoC |

**S3-Q1** — Tiến trình con bất thường của dịch vụ bị tấn công (máy chủ web) (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} parent_process_name IN ("httpd","apache2","nginx") process_name IN ("curl","sh","bash","dash","zsh","cmd.exe","powershell.exe","pwsh.exe","whoami","wget","nc","ncat") | stats count min(_time) as first_seen max(_time) as last_seen by dest, user, parent_process_name, process_name, process | head {{MAX_ROWS}}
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

### L1 — Trinh sát và đọc tệp ngoài DocumentRoot bằng path traversal trên Apache 2.4.49  ⟵ GỢI Ý CỦA LLM (chỉ chạy nếu người duyệt chấp nhận)

*Giai đoạn:* `reconnaissance` · ATT&CK: T1190, T1083 · *ý nghĩa:* dấu hiệu nỗ lực khai thác

Trước khi chạy lệnh, kẻ tấn công gửi các yêu cầu path traversal đã mã hóa (biến dấu chấm thành %2e) để thoát khỏi thư mục Alias và đọc tệp ngoài DocumentRoot, ví dụ /icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd, hoặc dùng biến thể mã hóa kép của CVE-2021-42013. Đây là cùng một chiến dịch với payload RCE mà core chỉ bắt ở đường dẫn /cgi-bin/.../bin/sh, nên bước dò quét và đọc tệp này thường xuất hiện sớm hơn và ở cả nhật ký lỗi của Apache, nơi URI traversal bị từ chối vẫn được ghi lại.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| http_path | `/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd` | có trong PoC |
| uri_pattern | `.%2e` | có trong PoC |
| log_message | `AH00126` | suy luận (không thấy nguyên văn trong PoC) |
| file_path | `/etc/passwd` | có trong PoC |

**L1-Q1** — Tìm các yêu cầu LFI dùng thư mục /icons/ làm điểm neo traversal (khác với payload RCE qua /cgi-bin/ trong core) và thống kê theo nguồn, đích, mã trạng thái (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} _raw="*/icons/.%2e/*" | stats count by src, dest, status | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, status, count
Hoạt động hợp lệ có thể khớp: Có thể trùng với công cụ quét lỗ hổng do chính đội bảo mật chạy, hoặc với proxy/chuẩn hóa URL nội bộ vô tình tạo chuỗi .%2e. Cần đối chiếu src với dải quét đã được phép và xem thời điểm có trùng với S2 hay không. Nhật ký truy cập web không ghi body của POST nên không thấy nội dung lệnh.

**L1-Q2** — Tìm dấu vết traversal trong nhật ký lỗi của Apache (nguồn app mà core chưa dùng), nơi URI bị từ chối vẫn được ghi kể cả khi không có bản ghi access log tương ứng (nguồn `app`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_APP}} earliest={{EARLIEST}} latest={{LATEST}} _raw="*%2e%2e*" | stats count by host, sourcetype | head {{MAX_ROWS}}
```
Trường kỳ vọng: host, sourcetype, count
Hoạt động hợp lệ có thể khớp: Chuỗi %2e%2e có thể xuất hiện trong nhật ký ứng dụng hợp lệ khi tham số URL được mã hóa hợp lệ, hoặc do trình thu thập nội dung hay ứng dụng khách gửi đường dẫn sai. Nếu index app có chứa cả nhật ký truy cập thì kết quả sẽ trùng một phần với truy vấn web; cần kiểm tra trường phân loại nguồn để loại nhiễu.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

### L2 — Máy chủ web bị chiếm gọi ra ngoài để tải công cụ hoặc kênh điều khiển  ⟵ GỢI Ý CỦA LLM (chỉ chạy nếu người duyệt chấp nhận)

*Giai đoạn:* `command_and_control` · ATT&CK: T1105, T1071.001 · *ý nghĩa:* dấu hiệu nỗ lực khai thác

Sau khi RCE qua CGI thành công, kẻ tấn công thường dùng chính các công cụ có trong PoC (curl, thư viện requests của python3) để tải công cụ giai đoạn sau hoặc mở kênh điều khiển ra Internet. Core chỉ nhìn thấy tiến trình con trên endpoint; nhật ký proxy/SWG phía ra ngoài cho thấy cùng hành vi đó dưới góc nhìn mạng, kể cả khi dữ liệu giám sát trên máy chủ web bị thiếu hoặc bị xóa.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| user_agent | `curl/` | có trong PoC |
| user_agent | `python-requests/` | suy luận (không thấy nguyên văn trong PoC) |
| command | `curl` | có trong PoC |

**L2-Q1** — Tìm lưu lượng HTTP ra Internet từ máy chủ web bằng user agent curl hoặc python-requests, dấu hiệu tải công cụ hoặc gọi kênh điều khiển sau khai thác (nguồn `proxy`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_PROXY}} earliest={{EARLIEST}} latest={{LATEST}} (http_user_agent="curl/*" OR http_user_agent="python-requests/*") | stats count by src, dest, http_user_agent | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, http_user_agent, count
Hoạt động hợp lệ có thể khớp: Nhiều máy chủ và công cụ giám sát hợp lệ dùng curl hoặc python-requests để gọi API, tải gói cập nhật hoặc kiểm tra tình trạng hoạt động của dịch vụ; truy vấn này không tự gắn được với máy chủ Apache bị khai thác nên phải lọc src theo dải IP máy chủ web, ưu tiên các đích lạ hoặc không thuộc danh sách miền được phép, và đối chiếu thời điểm với S3 trên endpoint.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

## Kiểm tra độ phủ nguồn (chạy trước)

Kết quả rỗng chỉ có ý nghĩa khi nguồn có dữ liệu trong cửa sổ.

**C-app** — Kiểm tra nguồn 'app' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_APP}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-endpoint** — Kiểm tra nguồn 'endpoint' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-proxy** — Kiểm tra nguồn 'proxy' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_PROXY}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
```

**C-web** — Kiểm tra nguồn 'web' có dữ liệu trong cửa sổ (rỗng ≠ sạch)

```spl
| tstats count min(_time) as first_seen max(_time) as last_seen where index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} by sourcetype | head 20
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

> Kế hoạch là gợi ý hỗ trợ quyết định; người săn mối đe dọa quyết định cuối cùng.
