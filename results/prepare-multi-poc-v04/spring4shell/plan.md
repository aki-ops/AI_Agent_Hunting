# Kế hoạch săn: Kế hoạch săn CVE-2022-22965

- **Plan ID:** `hp-cve-2022-22965-8acb4a61` · vòng 1
- **Tạo lúc:** 2026-10-26T03:22:16Z · model `deepseek-flash` · PEAK Assistant: không
- **plan_digest:** `8f8393d025390bcfe2e288478a81f98a` · **core_digest:** `d69081a063a32b26588a07a31355f999` (core_digest không đổi dù dùng model nào; plan_digest phải được chép vào kết quả khi gửi lại)
- **Quy trình thực hiện từng bước:** xem `RUNBOOK.md`. Công cụ chỉ đề xuất; mọi cổng duyệt do người quyết định.
- **Phạm vi của bản kế hoạch này:** chỉ giai đoạn **Prepare**. Không truy cập hệ thống nội bộ, không chạy PoC; các truy vấn dưới đây do đội Execute chạy trên dữ liệu của họ.

## Giả thuyết

Giả sử PoC công khai của CVE-2022-22965 được dùng để tấn công hệ thống của chúng ta; kiểm tra xem hệ thống có dấu hiệu bị khai thác không.

## Tình báo đầu vào

- **CVE:** CVE-2022-22965 · mức CRITICAL (9.8) · **CISA KEV: đã bị khai thác ngoài thực tế**
- **Mô tả:** A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution (RCE) via data binding. The specific exploit requires the application to run on Tomcat as a WAR deployment. If the application is deployed as a Spring Boot executable jar, i.e. the default, it is not vulnerable to the exploit. However, the nature of the vulnerability is more general, and there may be other ways to exploit it.
- **PoC:** [AabyssZG/SpringBoot-Scan](https://github.com/AabyssZG/SpringBoot-Scan) · 2,352 sao
- **PoC:** [BobTheShoplifter/Spring4Shell-POC](https://github.com/BobTheShoplifter/Spring4Shell-POC) · 379 sao
- **PoC:** [reznok/Spring4Shell-POC](https://github.com/reznok/Spring4Shell-POC) · 326 sao

## Hệ thống nào có thể bị ảnh hưởng

- **Sản phẩm:** cisco:cx_cloud_agent; oracle:communications_cloud_native_core_automated_test_suite; oracle:communications_cloud_native_core_console; oracle:communications_cloud_native_core_network_exposure_function; oracle:communications_cloud_native_core_network_function_cloud_native_environment; oracle:communications_cloud_native_core_network_repository_function
- **Phiên bản:** vmware:spring_framework <5.2.20; vmware:spring_framework >=5.3.0 <5.3.18; cisco:cx_cloud_agent <2.1.0; oracle:communications_cloud_native_core_automated_test_suite 1.9.0; oracle:communications_cloud_native_core_automated_test_suite 22.1.0; oracle:communications_cloud_native_core_console 1.9.0; oracle:communications_cloud_native_core_console 22.1.0; oracle:communications_cloud_native_core_network_exposure_function 22.1.0
- **Điều kiện để khai thác được:** Hệ thống chạy sản phẩm và phiên bản bị ảnh hưởng nêu trên, và dịch vụ có thể được kẻ tấn công truy cập tới.
- **Không áp dụng nếu:** Sản phẩm không có trong hệ thống, đã vá lên phiên bản không bị ảnh hưởng, hoặc dịch vụ không thể truy cập từ nguồn tấn công.

## Các giai đoạn tấn công

### S1 — Thăm dò và quét trước khi khai thác

*Giai đoạn:* `reconnaissance` · ATT&CK: T1595 · *ý nghĩa:* ngữ cảnh (nhiễu mong đợi)

Kẻ tấn công hoặc công cụ quét tự động thử User-Agent và đường dẫn đặc trưng của PoC để biết dịch vụ có dính lỗ hổng không. Đây là nhiễu mong đợi trên dịch vụ lộ ra ngoài: một kết quả khớp chưa cho thấy hệ thống bị xâm nhập.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| http_path | `/greeting` | có trong PoC |
| http_path | `/spring-war` | có trong PoC |

**S1-Q1** — Yêu cầu tới đường dẫn xuất hiện trong PoC (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} (uri_path="*/greeting*" OR uri_path="*/spring-war*") | stats count by src, dest, uri_path | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, uri_path, count
Hoạt động hợp lệ có thể khớp: Đường dẫn lấy từ ứng dụng minh hoạ trong PoC: có thể không tồn tại ở hệ thống thật, hoặc trùng đường dẫn hợp lệ của ứng dụng khác.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Nhiễu mong đợi trên dịch vụ lộ ra ngoài: chỉ ghi nhận, không coi là xâm nhập.
- khi không có kết quả → tiếp tục

### S2 — Gửi payload khai thác

*Giai đoạn:* `initial_access` · ATT&CK: T1190 · *ý nghĩa:* dấu hiệu nỗ lực khai thác · chạy sau S1

Yêu cầu chứa chuỗi payload, tham số hoặc header đặc trưng của PoC. Chứng minh có nỗ lực khai thác, chưa chứng minh thành công.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| http_param | `class.module.classLoader.resources.context.parent.pipeline.first.pattern` | có trong PoC |
| http_param | `class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat` | có trong PoC |
| http_param | `class.module.classLoader.resources.context.parent.pipeline.first.directory` | có trong PoC |
| http_param | `class.module.classLoader.resources.context.parent.pipeline.first.prefix` | có trong PoC |
| http_param | `class.module.classLoader.resources.context.parent.pipeline.first.suffix` | có trong PoC |

**S2-Q1** — Yêu cầu chứa chuỗi payload / tham số / header đặc trưng của PoC (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} (_raw="*class.module.classLoader.resources.context.parent.pipeline.first.pattern*" OR _raw="*class.module.classLoader.resources.context.parent.pipeline.first.fileDateFormat*" OR _raw="*class.module.classLoader.resources.context.parent.pipeline.first.directory*" OR _raw="*class.module.classLoader.resources.context.parent.pipeline.first.prefix*" OR _raw="*class.module.classLoader.resources.context.parent.pipeline.first.suffix*") | stats count by src, dest, uri_path | head {{MAX_ROWS}}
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
| file_name | `tomcatwar.jsp` | có trong PoC |
| file_name | `spring-form.war` | có trong PoC |
| file_name | `shell.jsp` | có trong PoC |
| command | `whoami` | có trong PoC |

**S3-Q1** — Truy cập tệp thực thi do PoC tạo (webshell) (nguồn `web`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_WEB}} earliest={{EARLIEST}} latest={{LATEST}} (uri_path="*tomcatwar.jsp*" OR uri_path="*shell.jsp*") | stats count by src, dest, uri_path, http_method | head {{MAX_ROWS}}
```
Trường kỳ vọng: src, dest, uri_path, http_method, count
Hoạt động hợp lệ có thể khớp: Tên tệp trùng một tệp hợp lệ của ứng dụng: so với nội dung tệp trên máy chủ.

**S3-Q2** — Tệp thực thi do PoC tạo xuất hiện trên máy chủ (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} (file_name="tomcatwar.jsp" OR file_name="spring-form.war" OR file_name="shell.jsp") | stats count by dest, user, file_path, file_name | head {{MAX_ROWS}}
```
Trường kỳ vọng: dest, user, file_path, file_name, count
Hoạt động hợp lệ có thể khớp: Quản trị viên hoặc bản cài đặt hợp lệ tạo tệp trùng tên.

**S3-Q3** — Tiến trình con bất thường của dịch vụ bị tấn công (ứng dụng Java) (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} parent_process_name IN ("java","java.exe","javaw.exe","tomcat*") process_name IN ("whoami","sh","bash","dash","zsh","cmd.exe","powershell.exe","pwsh.exe","curl","wget","nc","ncat") | stats count min(_time) as first_seen max(_time) as last_seen by dest, user, parent_process_name, process_name, process | head {{MAX_ROWS}}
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

### L1 — Lỗi ràng buộc dữ liệu Spring và thay đổi cấu hình ghi log Tomcat trong log ứng dụng  ⟵ GỢI Ý CỦA LLM (chỉ chạy nếu người duyệt chấp nhận)

*Giai đoạn:* `initial_access` · ATT&CK: T1190 · *ý nghĩa:* dấu hiệu nỗ lực khai thác

Khi kẻ tấn công gửi các tham số dạng class.module.classLoader... tới một endpoint ràng buộc dữ liệu của Spring MVC, tầng DataBinder/BeanWrapper sẽ ném lỗi ràng buộc (NotWritablePropertyException) và ghi chuỗi classLoader vào log ứng dụng. Nếu khai thác thành công, các thuộc tính ghi log của Tomcat (pipeline.first.pattern, prefix, suffix, directory, fileDateFormat) bị thay đổi và cũng để lại dấu vết trong log framework/máy chủ. Log ứng dụng là nguồn duy nhất nhìn thấy phần thân POST và thông báo lỗi này, trong khi access log thường không ghi body.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| log_message | `class.module.classLoader.resources.context.parent.pipeline.first.pattern` | có trong PoC |
| log_message | `pipeline.first.pattern` | có trong PoC |

**L1-Q1** — Tìm dấu vết lỗi ràng buộc và thay đổi cấu hình ghi log Tomcat trong log ứng dụng/framework (nguồn `app`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_APP}} earliest={{EARLIEST}} latest={{LATEST}} (_raw="*class.module.classLoader*" OR _raw="*pipeline.first.pattern*") | stats count by host, source | head {{MAX_ROWS}}
```
Trường kỳ vọng: host, source, count
Hoạt động hợp lệ có thể khớp: Ứng dụng Spring hợp pháp hiếm khi ghi chuỗi classLoader vào log, nhưng các lần quét lỗ hổng hoặc tham số lạ do người dùng gửi cũng có thể sinh lỗi ràng buộc tương tự; log ứng dụng có thể không ghi đủ thông báo lỗi nếu mức log thấp, nên số lượng thấp không chứng minh là không bị tấn công.

**Điểm dừng:**
- khi nguồn không có dữ liệu → bổ sung telemetry — Nguồn dữ liệu không có sự kiện nào trong cửa sổ: dừng giai đoạn này; kết quả rỗng KHÔNG có nghĩa là sạch.
- khi kết quả bị cắt ở trần dòng → thu hẹp rồi chạy lại — Chạm trần 200 dòng: thu hẹp (cửa sổ, host, giá trị) rồi chạy lại, không nới rộng.
- khi lỗi/quá thời gian → dừng giai đoạn — Lỗi hoặc quá thời gian: báo cho người vận hành, không tự thử lại vô hạn.
- khi hết ngân sách → dừng toàn kế hoạch — Hết ngân sách truy vấn hoặc thời gian: dừng toàn kế hoạch và báo phần đã làm.
- khi có ≥ 1 kết quả → tiếp tục — Có nỗ lực khớp PoC (chưa chứng minh thành công): ghi nhận, sang giai đoạn sau và pivot theo giá trị quan sát được.
- khi không có kết quả → tiếp tục — Không thấy nỗ lực khớp PoC trong cửa sổ.

### L2 — Tải công cụ và mở kết nối từ tiến trình Java của Tomcat sau khi webshell hoạt động  ⟵ GỢI Ý CỦA LLM (chỉ chạy nếu người duyệt chấp nhận)

*Giai đoạn:* `execution` · ATT&CK: T1059, T1105 · *ý nghĩa:* dấu hiệu nỗ lực khai thác

Sau khi file JSP độc hại được ghi vào webapps và được gọi với tham số cmd, lệnh của kẻ tấn công chạy như tiến trình con của java/Tomcat. Ngoài whoami và shell, kẻ tấn công thường dùng curl, wget, nc để tải công cụ giai đoạn sau hoặc mở reverse shell; các tiến trình này không nằm trong nhóm lệnh của kế hoạch lõi và là dấu hiệu hậu khai thác rõ ràng hơn.

| Dấu vết | Giá trị | Nguồn gốc |
|---|---|---|
| process | `curl` | suy luận (không thấy nguyên văn trong PoC) |
| process | `wget` | suy luận (không thấy nguyên văn trong PoC) |
| process | `nc` | suy luận (không thấy nguyên văn trong PoC) |
| http_param | `cmd` | có trong PoC |

**L2-Q1** — Phát hiện tiến trình tải công cụ/kết nối mạng được sinh ra từ tiến trình Java của Tomcat (nguồn `endpoint`, có chuỗi lấy từ PoC)

```spl
search index={{INDEX_ENDPOINT}} earliest={{EARLIEST}} latest={{LATEST}} parent_process_name IN ("java","java.exe","javaw.exe") process_name IN ("curl","wget","nc","ncat","socat","python3","perl") | stats count by dest, user, process_name, parent_process_name | head {{MAX_ROWS}}
```
Trường kỳ vọng: dest, user, process_name, parent_process_name, count
Hoạt động hợp lệ có thể khớp: Ứng dụng Java hợp pháp có thể gọi curl/wget để kiểm tra tình trạng hoạt động, tải cấu hình hoặc job định kỳ; cần đối chiếu thời điểm với các request đáng ngờ và kiểm tra địa chỉ đích có phải hạ tầng nội bộ bình thường hay không. Số lượng thấp không loại trừ được tấn công nếu endpoint telemetry không phủ máy chủ Tomcat.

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

## Đã loại bỏ / ghi chú của bộ kiểm tra

- note: bỏ user_agent 'Mozilla/5.0': User-Agent của trình duyệt thường, quá chung để làm dấu hiệu

> Kế hoạch là gợi ý hỗ trợ quyết định; người săn mối đe dọa quyết định cuối cùng.
