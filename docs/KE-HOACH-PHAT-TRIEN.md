# Kế hoạch phát triển và báo cáo hiện trạng — AI_Agent_Hunting

- **Trạng thái:** bản kế hoạch nội bộ, phiên bản 1.0
- **Nhánh làm việc:** `huy` @ `85435bf` (git sạch tại thời điểm viết)
- **Ngày:** 2026-11-09
- **Người đọc:** tác giả, người hướng dẫn, và bất kỳ ai tiếp nhận kho mã
- **Tài liệu tham chiếu:** `README.md`, `docs/PREPARE-WORKFLOW.md`, `docs/TOM-TAT-KIEN-TRUC-PREPARE.md`, `docs/BAO-CAO-KIEM-TRA-QUY-TRINH.md`, `docs/thesis/`

## 0. Cách đọc tài liệu này

Ba mục đích tách rời, đừng trộn:

1. **Mục 3–5** mô tả *ý tưởng và khung làm*: hệ thống làm gì, dựa trên framework nào, bất biến nào không được phá.
2. **Mục 6–7** là *báo cáo hiện trạng*: cái gì đã có, cái gì chưa, kèm bằng chứng cụ thể trong mã và trong `results/`.
3. **Mục 8–13** là *kế hoạch*: các pha, tiêu chí nghiệm thu, số liệu đo, rủi ro và câu hỏi mở.

Quy ước trung thực, áp dụng cho toàn tài liệu:

- **[ĐÃ KIỂM CHỨNG]** = có test tự động hoặc có kết quả chạy lưu trong kho.
- **[CHƯA KIỂM CHỨNG]** = có mã nhưng chưa chạy trên môi trường thật, hoặc mới là thiết kế.
- Không có mục nào trong tài liệu này được phép biến `[CHƯA KIỂM CHỨNG]` thành `[ĐÃ KIỂM CHỨNG]` mà không kèm lệnh tái chạy được.

Số liệu test tại thời điểm viết: `pytest tests -q` → **203 passed** (toàn bộ trên dữ liệu cục bộ, không cần mạng, không cần LLM).

**Về hình:** tài liệu có 10 sơ đồ **mermaid** vẽ trực tiếp (H1, H3, H4, H5, H11, H12, H13, H15, H16, H17) và 6 ô **ảnh chụp** cần bạn dán (H2, H6, H7, H8, H14, H18). Mỗi ô ảnh ghi rõ nội dung, cách lấy, câu chú thích và trạng thái. Danh mục đầy đủ ở **Phụ lục A**. Khi dán ảnh, giữ dòng chú thích `*Hình N. …*` ngay dưới ảnh rồi xoá phần ghi chú `>` đi. Sơ đồ mermaid đã render sẵn, chỉ cần đọc lại khi xuất bản.

## 1. Hệ thống này là gì

Một công cụ **chuẩn bị săn mối đe dọa** (threat hunt preparation). Đầu vào là một lỗ hổng/PoC công khai; đầu ra là một **kế hoạch săn** có schema, gồm giả thuyết, các giai đoạn tấn công theo ATT&CK, dấu vết từng giai đoạn, truy vấn SPL chỉ đọc có placeholder, giới hạn, điểm dừng, truy vấn kiểm tra độ phủ nguồn, và một quy trình từng bước có cổng người duyệt.

Hệ thống **không** chạy PoC, **không** kết nối SIEM, **không** tự chạy truy vấn, **không** tự kết luận. Nó đề xuất; con người duyệt; đội khác chạy; hệ thống đọc kết quả và đề xuất bước tiếp.

**Ngoài phạm vi (chủ động, không phải thiếu sót):** huấn luyện mô hình học máy, tự động phản ứng sự cố, đánh giá định lượng trên nhiều bộ dữ liệu. Lưu ý: *huấn luyện* ngoài phạm vi, nhưng *phân loại bằng LLM* thì **không** — hạ tầng cho việc đó đã có và đang chạy (xem 3.5 và 6.9).

**Hình 1. Ranh giới trách nhiệm: hệ thống chỉ làm Prepare, không chạm hệ thống nội bộ.**

```mermaid
flowchart TD
    A["Nguồn công khai: NVD, CISA KEV, GitHub PoC"] --> B["Thu tình báo + trích dấu vết tất định"]
    B --> C["Lõi kế hoạch: mã, không phụ thuộc model"]
    B --> D["LLM: gợi ý có nhãn, qua bộ kiểm SPL"]
    C --> E["HuntPlan + RUNBOOK + digest"]
    D --> E
    E --> F{"Người duyệt R0"}
    F -->|"từ chối"| C
    F -->|"duyệt"| G["bind: index thật + cửa sổ tuyệt đối"]
    G --> H["Đội Execute chạy trên Splunk của họ"]
    H --> I["verify: không LLM, 7 quyết định"]
    I --> J{"Người quyết định cuối"}
    J -->|"REFINE"| F
```

Ba vùng tin cậy trong sơ đồ: đầu vào **không tin cậy** (ô A), vùng **ta kiểm soát** (B–I), và vùng **người/đội khác** (F, H, J). Mọi đường đi qua D đều phải qua bộ kiểm tĩnh trước khi vào E.

## 2. Hiện trạng trong một bảng

| Hạng mục | Trạng thái | Bằng chứng |
|---|---|---|
| Lõi kế hoạch tất định (S1/S2/S3, truy vấn, điểm dừng, giới hạn, độ phủ) | **[ĐÃ KIỂM CHỨNG]** bằng test | `src/hunting/plan/core.py`, `tests/unit/test_plan_language_parent.py`, `test_plan_controls.py` |
| Kiểm tra tĩnh SPL hai lớp (`check_spl`, `bind`+`lint_bound`) | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/safety.py`, `tests/unit/test_conformance.py` |
| Quy trình 20 quy tắc + fuzz `verify` 300 bộ | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/conformance.py`; 4/4 PoC đạt 20/20 (`results/prepare-multi-poc-v04/*/check.txt`) |
| `verify` 7 quyết định, có chữ ký `plan_digest` + người duyệt | **[ĐÃ KIỂM CHỨNG]** bằng fuzz | `src/hunting/plan/verify.py` |
| `bind` từ chối ánh xạ nguy hiểm | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/render.py`, `test_plan_controls.py` |
| Chạy SPL trên Splunk thật | **[CHƯA KIỂM CHỨNG]** — nhánh này không có adapter | `src/hunting/adapters/` chỉ có `cdb_adapter.py` |
| `verify` nhận kết quả thật của một đội Execute | **[CHƯA KIỂM CHỨNG]** | mới thử bằng kết quả giả lập/sinh ngẫu nhiên |
| Pipeline Execute cũ trên BOTS v1 (SQLite) | **[ĐÃ KIỂM CHỨNG]** nhưng là nhánh phụ | 0 FP / 4,38M dòng, Joomla MATCHED (`docs/EVAL-GROUND-TRUTH.md`) |
| Hạ tầng LLM (client OpenAI-compatible, retry, fallback model, đếm token, temperature 0, che dữ liệu) | **[ĐÃ KIỂM CHỨNG]** — đã gọi API thật | `src/hunting/llm.py`: `LlmSettings`, `PeakLlm`, `build_llm`, `RETRY_DELAYS`, `METER`; đã chạy `deepseek-flash`, `deepseek-v4-pro`, `nemotron` |
| Bộ phân loại bằng LLM (LLM-as-judge: TP/FP/INCONCLUSIVE/NO_SIGNAL, đa số phiếu, fail-closed) | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/poc/judge.py` (`judge_run`, `combine_judgments`, `parse_judgment`); nối qua `--poc-judge` |
| Lớp Act (draft SPL, kiểm tĩnh, backlog append-only, stakeholder note) | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/act/act.py`; `commit_act` gọi trong `pipeline.py:103` |
| Săn `M-ATH` đầu-cuối | **[MỘT PHẦN]** — có bộ phân loại và định dạng lead, thiếu bộ sinh lead | `act.py` đã có `spl_from_lead`, `backlog_from_math`, `kind="rare_sequence"`; **chưa có** module sinh lead |
| Săn `baseline` đầu-cuối | **[MỘT PHẦN]** — có định dạng đầu ra, thiếu bộ dựng đường cơ sở | `act.py` có `spl_from_outlier`, `backlog_from_baseline`; **chưa có** module dựng baseline |
| Vòng tri thức (feedback từ quyết định của người) | **[CHƯA CÓ]** | — |

> **⬜ [H2] ẢNH — chèn tại đây**
>
> - **Nội dung ảnh:** ảnh chụp phần đầu một `plan.md` thật (dòng `plan_digest`/`core_digest`, mục giả thuyết, mục "Việc con người phải tự làm") để người đọc thấy sản phẩm thật trông thế nào.
> - **Cách lấy:** mở `results/prepare-multi-poc-v04/log4shell/plan.md`, chụp 15–20 dòng đầu, che đường dẫn tuyệt đối trên máy.
> - **Chú thích dưới ảnh:** *Hình 2. Đầu ra thật: digest, giả thuyết và phần việc dành cho người.*
> - **Gợi ý:** cỡ chữ đủ đọc khi in A4; khung viền mảnh.
> - **Trạng thái:** cần chụp.

## 3. Framework sử dụng

### 3.1. Khung quy trình: PEAK

PEAK (**P**repare, **E**xecute, **A**ct with **K**nowledge) là quy trình săn của Splunk SURGe. Đây là khung *quy trình*, không phải thư viện; dự án dùng nó để chia ranh giới trách nhiệm và để đặt tên cho từng cổng người duyệt.

Ánh xạ hiện tại:

| Pha PEAK | Dự án làm gì | Ai làm |
|---|---|---|
| **Prepare** | Toàn bộ lõi: thu tình báo, ABLE, giả thuyết, bước săn, truy vấn, giới hạn, điểm dừng | **Mã** (tất định), LLM chỉ gợi ý thêm |
| **Execute** | Hợp đồng `ResultBundle` + `verify` | **Đội khác**, ngoài dự án |
| **Act** | Bảy quyết định có lý do, luôn `human_required=true` | Máy đề xuất, **người** quyết |
| **Knowledge** | `plan_digest`/`core_digest`, nhãn xuất xứ, `dropped`, `leads`, `protocol_issues` | Mã |

**Hình 3. Ánh xạ phạm vi: chỉ pha Prepare do dự án đảm nhiệm.**

```mermaid
flowchart LR
    P["Prepare — mã tất định + LLM gợi ý"] --> E["Execute — đội khác"]
    E --> A["Act — máy đề xuất, người quyết"]
    A --> K["Knowledge — digest, nhãn, lead"]
    K -->|"vòng sau / backlog"| P
    A -->|"REFINE"| P
```

Bốn pha đều có mặt trong thiết kế, nhưng mức độ hiện thực rất khác nhau: Prepare đã có lõi và test; Execute mới có hợp đồng; Act có lớp ghi nhận nhưng chưa được nối vào luồng Prepare; Knowledge mới ở dạng digest. Chi tiết ở mục 7.

PEAK có **ba loại săn**: hypothesis-driven, **baseline**, **M-ATH** (Model-Assisted). Loại thứ nhất là hướng chính. Hai loại còn lại **không cần huấn luyện mô hình** vì đã có LLM: xem 3.5.

### 3.2. Mô hình dấu vết: ABLE + ATT&CK + CIM

- **ABLE** (Actor, Behavior, Location, Evidence): mỗi giai đoạn có `observables` gắn nhãn `from_poc` hoặc `inferred`, nên đọc được đâu là dữ liệu, đâu là suy đoán.
- **ATT&CK**: `technique_ids` bị lọc theo regex `T\d{4}(\.\d{3})?`; giai đoạn lõi gắn T1595 / T1190 / T1059, T1071, T1505.003.
- **Splunk CIM**: tên trường trung lập (`uri_path`, `parent_process_name`, `query`, `url`) để kế hoạch dùng được ở nhiều triển khai mà không biết index thật.

### 3.3. PEAK Assistant (Cisco Talos)

Dùng làm *tham khảo có nhãn*, không làm nguồn sự thật: `prepare.py` gọi `able_table`/`plan_hunt`, kết quả là ngữ cảnh cho người và cho LLM. Mất mạng, hết khoá, model lỗi → bỏ qua, lõi không đổi. Chi phí: ~104 nghìn token/lượt khi bật PEAK so với ~14–17 nghìn khi tắt (`docs/BAO-CAO-KIEM-TRA-QUY-TRINH.md` mục 7).

### 3.4. Khung kỹ thuật

Python ≥ 3.12; `pydantic` strict (`extra="forbid"`) cho hai hợp đồng `HuntPlan`/`ResultBundle`; JSON Schema sinh bằng `main.py schema`; `pytest` + `ruff`; SHA-256 trên JSON chuẩn hoá cho digest; cache đĩa cho nguồn công khai; CLI `argparse` với 5 lệnh `plan|bind|verify|check|schema`.

### 3.5. LLM: đã có, và đã có cả bộ phân loại

Đây là chỗ dễ hiểu sai nhất, nên nói rõ: **dự án không cần huấn luyện mô hình để làm M-ATH**, vì hai thứ cần thiết đều đã có.

**(a) Đường gọi LLM hoàn chỉnh và đã chạy thật.** `llm.py` dựng client OpenAI-compatible từ `.env`, có retry với backoff (3/10/25 giây) vì gateway hay trả 404 giả, chuyển model dự phòng khi model chết, đếm token cho mọi lời gọi kể cả agent bên trong PEAK, temperature 0 cho judge, giãn cách giữa các lời gọi, che dữ liệu trước khi gửi bằng `--redact`, và trần ngân sách token cứng. Đã gọi thành công ba model thật (`deepseek-flash`, `deepseek-v4-pro`, `nemotron`).

**(b) Một bộ phân loại bằng LLM đúng hình dạng M-ATH.** `poc/judge.py` nhận một bó bằng chứng ngắn (tối đa 10 dòng, luôn giữ trường phân biệt mạnh nhất), trả JSON nghiêm ngặt `{verdict, confidence, rationale}`, verdict thuộc `TRUE_POSITIVE | FALSE_POSITIVE | INCONCLUSIVE | NO_SIGNAL`. Nó bỏ phiếu đa số trên N lần gọi và **lấy độ tin cậy thấp nhất trong nhóm đa số**; không có đa số thì trả `INCONCLUSIVE` 0; phản hồi không parse được thì cũng `INCONCLUSIVE`; không có dòng nào thì **không gọi LLM** mà trả `NO_SIGNAL`. Đó chính là “máy phân loại” mà M-ATH cần, chỉ khác là nó đang được nuôi bằng vết khớp predicate chứ bằng danh sách ứng viên bất thường.

**Vậy còn thiếu gì?** Chỉ còn **bộ sinh ứng viên** (tầng rẻ, tất định) và việc nối dây: hiện judge chỉ chạy sau một lượt PoC, không có bước nào quét dữ liệu để đề xuất “chỗ đáng nhìn”. `act.py` đã chuẩn bị sẵn đầu ra cho loại này (`spl_from_lead` hiểu `kind="rare_sequence"`, `backlog_from_math` đọc `lead_id`/`score`, `stakeholder_summary` có nhánh `kind="math"` với câu “analyst adjudicates top API-LLM leads”), nhưng **không có module nào sinh lead**. Đó là toàn bộ Pha 4, và nó là việc nối dây, không phải nghiên cứu mô hình.

Giới hạn phải giữ: LLM không thấy toàn bộ log, chỉ thấy ứng viên đã lọc và đã che; verdict của nó là **advisory**, không tự leo thang; đây là *phân loại bằng LLM*, không phải mô hình đã hiệu chỉnh trên dữ liệu của tổ chức.

## 4. Bất biến thiết kế (không được phá)

1. **LLM không tạo bằng chứng.** Bản ghi chỉ đến từ nguồn; LLM chỉ viết truy vấn và văn bản.
2. **Đầu ra LLM không bao giờ được thực thi trực tiếp.** Mọi truy vấn qua `check_spl`, rồi qua `lint_bound`; hỏng thì gửi lại sửa (≤3 lượt) rồi loại.
3. **Lõi không phụ thuộc model.** `core_digest` chỉ băm phần mã dựng; đã đo 5 cấu hình (không LLM, khoá 401, model 404, hai model thật) cho cùng `ab80eec6…`.
4. **Gợi ý LLM không quyết định.** Không có `escalate`, bị `verify` bỏ qua, người chấp nhận từng cái.
5. **Rỗng ≠ sạch.** `COLLECT_DATA`, `NO_DATA`, `ACCEPT_NO_EVIDENCE` là ba trạng thái khác nhau.
6. **Hậu khai thác phải neo vào dịch vụ bị tấn công.** Truy vấn tiến trình trên endpoint bắt buộc lọc `parent_process_name`; thiếu thì loại, không đoán.
7. **Người duyệt là dữ liệu, không phải lời hứa.** `approved_by`, `approved_at`, `plan_digest` bắt buộc trong kết quả; sai thì `REJECT_RESULTS`.
8. **Một chỉ mục thật, một cửa sổ tuyệt đối ≤ 90 ngày, `head N` bắt buộc.**
9. **Không có mã PoC nào được chạy.** Chỉ đọc văn bản qua ba host cố định.

**Hình 4. Ranh giới tin cậy: mọi đầu ra LLM đều phải qua kiểm tra tĩnh trước khi rời dự án.**

```mermaid
flowchart TD
    subgraph U["Không tin cậy"]
        A["README, mã PoC, văn bản CVE"]
    end
    subgraph T["Ta kiểm soát"]
        B["Trích dấu vết tất định"]
        C["Lõi: mã dựng truy vấn"]
        D["LLM: gợi ý"]
        E["Bộ kiểm tĩnh check_spl"]
        F["Digest + nhãn xuất xứ"]
    end
    subgraph X["Đội khác"]
        G["Splunk của họ"]
    end
    subgraph H["Người"]
        I["Duyệt R0"]
        J["Quyết định cuối"]
    end
    A --> B
    B --> C
    B --> D
    C --> E
    D --> E
    E --> F
    F --> I
    I --> G
    G --> J
```

## 5. Mô hình đe dọa của chính công cụ

| Đe dọa | Vector | Giảm thiểu hiện có |
|---|---|---|
| Prompt injection trong README/mã PoC | văn bản không tin cậy | hàng rào `<<< >>>` + nhãn UNTRUSTED, system prompt "bỏ qua chỉ dẫn", và quan trọng nhất là đầu ra không được thực thi |
| Truy vấn làm sập search head | LLM viết `index=*`, `eventstats`, `sort 0` | allow-list lệnh, cấm lệnh giữ toàn tập trong RAM, một index, `head N`, trần 1.500 ký tự |
| Kết quả bị đầu độc (attacker điều khiển log) | giá trị từ dòng kết quả nhúng vào truy vấn pivot | `spl_literal` lọc ký tự nghiêm ngặt; pivot vẫn qua `check_spl` |
| Kết quả của kế hoạch khác / bị sửa sau duyệt | `plan_id`, `plan_digest` | từ chối, ghi `protocol_issues` |
| Lộ dữ liệu nội bộ ra LLM | prompt | LLM chỉ thấy văn bản công khai; `verify`/`bind` không gọi LLM |
| Lộ khoá API | `.env`, log | `.env` không track; khoá chỉ đi cùng host của nó; `docs` ghi placeholder |
| Chuyển hướng HTTP sang host lạ | redirect | không auto-follow; mỗi hop kiểm lại https + allow-list, tối đa 3 |
| Duyệt hình thức (không đọc thật) | quy ước | **chưa giải được**, chỉ kiểm được tên và digest |

**Hình 5. Tám vector tấn công vào chính công cụ và điểm chặn tương ứng.**

```mermaid
flowchart LR
    V1["Prompt injection trong PoC"] --> M1["Hàng rào dữ liệu + không thực thi đầu ra"]
    V2["Truy vấn làm sập search head"] --> M2["Allow-list lệnh + head N + một index"]
    V3["Đầu độc kết quả"] --> M3["spl_literal + check_spl lại"]
    V4["Kết quả kế hoạch khác"] --> M4["plan_digest + REJECT_RESULTS"]
    V5["Lộ dữ liệu nội bộ"] --> M5["LLM chỉ thấy văn bản công khai"]
    V6["Lộ khoá API"] --> M6[".env không track, khoá theo host"]
    V7["Redirect sang host lạ"] --> M7["Không auto-follow, kiểm lại từng hop"]
    V8["Duyệt hình thức"] --> M8["CHƯA chặn được, chỉ kiểm tên + digest"]
```

## 6. Những gì đã đạt được

### 6.1. Lõi Prepare tất định

`src/hunting/plan/core.py` dựng S1 (ngữ cảnh), S2 (nỗ lực khai thác), S3 (hậu khai thác) từ dấu vết trích tất định. Nó lọc nhiễu có chủ đích: đường dẫn quá chung (`/all`, `/Request`), tệp hệ thống (`svchost.exe`), User-Agent trình duyệt, chuỗi giống regex/biến. Nó **tự loại** truy vấn của chính mình nếu không qua `check_spl`, và ghi lý do vào `notes`.

Điểm mạnh về an toàn: khi không suy ra được họ tiến trình cha từ tên sản phẩm trong CVE, nó **không** dựng truy vấn tiến trình mà ghi vào `manual_todo`. Khi cả ba giai đoạn rỗng, nó nói rõ là không có truy vấn lõi. Khi một giai đoạn vắng, nó nói ra (`gap()`), không để lỗ im lặng.

> **⬜ [H6] ẢNH — chèn tại đây**
>
> - **Nội dung ảnh:** ảnh chụp khối S3 trong `core.py` (phần dựng truy vấn tiến trình cha và nhánh `manual_todo`), tô sáng hai dòng: `parent_process_name IN (...)` và nhánh ghi việc cho người.
> - **Cách lấy:** mở `src/hunting/plan/core.py`, chụp khoảng dòng 234–248.
> - **Chú thích dưới ảnh:** *Hình 6. Không đoán: thiếu họ tiến trình cha thì ghi việc cho người thay vì phát truy vấn nhiễu.*
> - **Gợi ý:** nền tối hoặc sáng đều được, miễn tương phản; che số dòng nếu không cần.
> - **Trạng thái:** cần chụp.

### 6.2. Hợp đồng và kiểm tra

`HuntPlan` và `ResultBundle` là dữ liệu có schema, `extra="forbid"`, sinh JSON Schema. `check_spl` chạy nhiều nhóm luật (allow-list lệnh, một index, literal chọn lọc, chặn lệnh ngốn RAM, trần độ dài và số công đoạn); `lint_bound` chạy lại sau khi gắn. `index_name_problem` chặn `*` và `_internal`. `resolve_window` chặn cửa sổ đảo, quá 90 ngày, ở tương lai. `widen_fragments` tự bọc `*…*` cho mảnh payload, vì trong Splunk `field="x"` là khớp chính xác và một mảnh payload so sánh kiểu đó sẽ **không bao giờ** khớp.

### 6.3. Quy trình có người trong vòng lặp

`plan/runbook.py` sinh `RUNBOOK.md` hoàn toàn bằng mã: R0 duyệt → bind → độ phủ → từng truy vấn một bước → cổng người sau mỗi giai đoạn → nộp kết quả → quyết định. Mỗi cổng kết thúc bằng câu hỏi chỉ người trả lời được. Kế hoạch Log4Shell sinh 27 bước, 14 bước có câu hỏi người.

> **⬜ [H7] ẢNH — chèn tại đây**
>
> - **Nội dung ảnh:** ảnh chụp một bước cổng người trong `RUNBOOK.md` (mục "Ghi lại", "Dừng lại nếu", "Quyết định của người" + hai ô trống ký tên/thời điểm).
> - **Cách lấy:** mở `results/prepare-multi-poc-v04/log4shell/RUNBOOK.md`, chọn một bước `kind=gate` bất kỳ.
> - **Chú thích dưới ảnh:** *Hình 7. Mỗi cổng giai đoạn kết thúc bằng câu hỏi chỉ người trả lời được.*
> - **Gợi ý:** chụp đủ cả phần "Dừng lại nếu" để thấy đây là cổng thật, không phải checklist trang trí.
> - **Trạng thái:** cần chụp.

### 6.4. `verify` và vòng pivot

Bảy quyết định theo thứ tự ưu tiên, `human_required=true` luôn bật. Pivot chỉ sinh khi có lead mới đủ an toàn; cửa sổ tự thu về ±1 giờ; kế hoạch mới có `plan_digest` mới nên **buộc duyệt lại từ R0**.

### 6.5. Kiểm tra quy trình tự động

`conformance.py` mã hoá 20 quy tắc: 14 quy tắc tĩnh P1–P14 và 6 bất biến động V1–V6 (fuzz 300 bộ kết quả ngẫu nhiên mỗi kế hoạch). Bốn PoC Log4Shell, Spring4Shell, Apache httpd, ProxyLogon đều đạt 20/20; kế hoạch ProxyLogon đầu tiên **trượt** P14 trước khi sửa, đúng mục đích quy tắc sinh ra.

> **⬜ [H8] ẢNH — chèn tại đây**
>
> - **Nội dung ảnh:** ảnh chụp dòng kết quả `check`: `[+] hp-cve-2021-44228-…: 20 rules, 0 FAIL, 0 WARN (verify fuzzed with 300 random result sets, seed 7)`.
> - **Cách lấy:** `cat results/prepare-multi-poc-v04/log4shell/check.txt`; hoặc chụp terminal khi chạy lại `main.py check --plan … --fuzz 300`.
> - **Chú thích dưới ảnh:** *Hình 8. Kiểm tra tự động 20 quy tắc trên kế hoạch Log4Shell, kèm fuzz 300 bộ kết quả.*
> - **Gợi ý:** hiện cả `seed` để người đọc tái lập được; nền terminal tối.
> - **Trạng thái:** cần chụp.

### 6.6. Thực nghiệm trung thực

| PoC | Giai đoạn lõi | Gợi ý LLM | Bước runbook | `check` |
|---|---|---|---|---|
| Log4Shell | S1(2) S2(1) S3(5) | 4 | 27 | 20/20 |
| Spring4Shell | S1(1) S2(1) S3(3) | 2 | 19 | 20/20 |
| Apache httpd | S2(1) S3(1) | 3 | 17 | 20/20 |
| ProxyLogon | S3(4) | — (offline) | 12 | 20/20 |

Token: 14.022–17.390 khi `--no-peak`; 0 cho `bind`/`verify`/`check`/pivot. Chín lỗi do chạy thật và rà soát phát hiện đều được ghi lại cùng cách sửa (`docs/BAO-CAO-KIEM-TRA-QUY-TRINH.md` mục 4).

**Hình 9. Chỉ bước lập kế hoạch tốn token; PEAK chiếm khoảng 80% khi bật.**

```mermaid
xychart-beta
    title "Token mỗi lượt theo cấu hình (trục từ 0)"
    x-axis ["Log4Shell -no-peak", "Spring4Shell -no-peak", "Apache -no-peak", "ProxyLogon +PEAK"]
    y-axis "Token" 0 --> 120000
    bar [15976, 17390, 14022, 104434]
```

`bind`, `verify`, `check` và mọi vòng pivot đều 0 token. Số liệu lấy từ bộ đếm của hệ thống qua phản hồi API (`docs/BAO-CAO-KIEM-TRA-QUY-TRINH.md` mục 7); hai CVE khác nhau khi so với lần có PEAK nên tỷ lệ 80% chỉ là ước lượng.

### 6.7. Pipeline Execute cũ (nhánh phụ, giữ làm bộ thử cục bộ)

Adapter CDB/SQLite + `poc/agent.py` + luật khuyến nghị + judge: 0 FP trên 4,38 triệu dòng benign, Joomla RCE MATCHED trên 19,7 nghìn dòng tấn công thật, judge INCONCLUSIVE 0,82 và đó là kết luận **đúng** (chỉ thấy recon, thiếu payload khai thác).

**Hình 10. Đặc thù tuyệt đối trên tập benign: FP = 0 cho cả bốn PoC sau khi sửa.** (pha tấn công thật chỉ đo được một pha — xem `docs/EVAL-GROUND-TRUTH.md` mục 4, cửa sổ 21:36–22:22 UTC ngày 2016-08-10)

```mermaid
xychart-beta
    title "Số false positive trên 4,38M dòng benign"
    x-axis ["powershell-enc", "c2-beacon", "office-macro", "credential-phish"]
    y-axis "FP" 0 --> 120
    bar [0, 0, 0, 0]
```

Trước khi sửa, `EQUALS` đi qua `LIKE` khiến `powershell.exe` khớp cả `splunk-powershell.exe` (100 dòng oan trên 4,38 triệu). Cột đều bằng 0 ở đây là kết quả **sau** bản sửa đó.

### 6.8. Nhánh song song `origin/tune`

Một dòng phát triển khác (155 tệp `src`, +48,8k dòng) có engine v9, adapter Splunk thật, `capabilities/` (census, semantic index, profile cache, route resolver), `m2_abduction/` và `configs/splunk_botsv2.yaml`. Nhánh này **đã có** batch cap (`max_profiles_per_batch=2`), pipeline `fieldsummary`, biến `SPLUNK_PROFILE_SOURCE_LIMIT` (mặc định **không giới hạn**) và chọn manifest theo index trong `cli.py`.

### 6.9. Lớp Act đã có sẵn phần máy

Dễ đọc lướt mà bỏ qua: `src/hunting/act/act.py` đã có gần đủ pha Act, theo đúng ba loại săn của PEAK:

- `validate_spl` — kiểm tĩnh (chỉ đọc, cấm `delete`/`outputlookup`/`collect`/`sendemail`/`map`/`script`, ngoặc kép cân bằng), rồi tuỳ chọn gọi **live parser** của Splunk `| /services/search/parser`; lỗi mạng thì đánh `unreachable` chứ không đánh “hợp lệ”.
- `commit_act` — ghi `spl_validation.json`, `backlog.jsonl` kiểu append-only, và `stakeholder.md` cho mỗi lượt. Đã được nối trong `pipeline.py`.
- `stakeholder_summary(kind=...)` — câu chốt riêng cho `poc`, `baseline`, `math`; nhánh `math` ghi đúng “analyst adjudicates top API-LLM leads (TP/FP) trước khi alert”.
- `spl_from_outlier`, `backlog_from_baseline`, `spl_from_lead`, `backlog_from_math` — bộ dựng SPL và backlog cho baseline và M-ATH.

Ba thiếu sót cụ thể, không lớn: (1) `live_checker` có tham số nhưng **không nơi nào truyền vào**, nên kiểm bằng parser thật chưa từng chạy; (2) chỉ `kind="poc"` được nối, hai nhánh kia chưa có bộ sinh dữ liệu; (3) chưa có lệnh CLI cho `baseline`/`math` — `cli.py` chỉ có một lệnh phẳng cho PoC, adapter chỉ có CDB.

## 7. Khoảng trống so với PEAK

| Thành phần PEAK | Có? | Ghi chú |
|---|---|---|
| Prepare: chủ đề → nghiên cứu → ABLE → giả thuyết → phạm vi → kế hoạch | **Một phần** | lõi có; *phạm vi* và *thời lượng* chưa phải đầu vào thật, chỉ có `--lookback` mặc định 14 ngày |
| Execute có kiểm soát | **Hợp đồng có, thực thi chưa** | `verify` mới nhận dữ liệu tổng hợp |
| Act | **Gần đủ phần máy, chưa nối** | đã có validate SPL (kể cả parser thật, nhưng chưa truyền checker), backlog append-only, stakeholder note (`act.py`); Act *trong luồng Prepare* thì chưa nối |
| Knowledge / học từ quyết định | **Không** | — |
| Săn `baseline` | **Hạ tầng có, bộ dựng nền chưa** | `act.py` có `spl_from_outlier`/`backlog_from_baseline`; thiếu module dựng đường cơ sở |
| Săn `M-ATH` | **Hạ tầng có, bộ sinh lead chưa** | `judge.py` đã là bộ phân loại LLM (verdict + đa số phiếu + fail-closed); `llm.py` đã gọi API thật; `act.py` đã nhận định dạng lead; thiếu bước lọc ứng viên |

Nói thẳng: hệ thống hiện **không** phải một triển khai PEAK đầy đủ. Nó là một Prepare-only rất chặt, có hợp đồng bàn giao và vòng xác minh. Ba pha còn lại là kế hoạch, không phải hiện trạng — **trừ Act**, vốn đã có phần máy nhưng chưa nối. Riêng M-ATH và baseline thiếu đúng một mắt: bộ sinh ứng viên. Cả hai đều không cần huấn luyện mô hình.

**Hình 11. Khoảng trống so với PEAK và pha kế hoạch sẽ lấp từng ô.**

```mermaid
flowchart TD
    A["Prepare: thiếu phạm vi/thời lượng thành đầu vào"] --> P3["Pha 3 lấp"]
    B["Execute: có hợp đồng, chưa chạy thật"] --> P1["Pha 1 lấp"]
    C["Act: có máy, chưa nối vào luồng"] --> P2["Pha 2 lấp"]
    D["Knowledge: chưa có vòng ghi nhận quyết định"] --> P6["Pha 6 lấp"]
    E["M-ATH: có bộ phân loại LLM, thiếu bộ sinh lead"] --> P4["Pha 4 lấp"]
    F["baseline: có định dạng đầu ra, thiếu đường cơ sở"] --> P5["Pha 5 lấp"]
```

## 8. Kế hoạch phát triển

Nguyên tắc xếp thứ tự: **chứng minh được trên môi trường thật trước khi mở rộng phạm vi**. Không làm pha sau khi pha trước chưa đạt tiêu chí nghiệm thu.

### Pha 0 — Ổn định và hợp nhất hai dòng mã (1–1,5 tuần)

Vấn đề: `huy` và `origin/tune` đã lệch 47/32 commit và 186 tệp trong `src`. Hai dòng có hai kiến trúc khác nhau; sớm muộn phải chọn.

| Việc | Chi tiết | Nghiệm thu |
|---|---|---|
| 0.1 Chọn dòng chính | Khuyến nghị: giữ `huy` làm chuẩn (nhỏ, đã có hợp đồng + conformance), **cổng** adapter Splunk từ `tune` vào | tài liệu quyết định 1 trang, có lý do |
| 0.2 Cổng adapter Splunk | Chỉ lấy `m5_adapter/splunk_adapter.py` + test, không lấy engine v9 | `pytest` xanh; adapter chạy được trên container |
| 0.3 Chốt `.env.example` | đủ biến, không có khoá thật | `git grep sk-or-v1` chỉ ra `.env` |
| 0.4 Dọn `results/` cũ | giữ 4 PoC v0.4 + BOTS v1 run; bỏ phần trùng | `results/` ≤ 20 tệp |
| 0.5 Bảo vệ bí mật | thêm bài kiểm tra CI chặn commit `.env` | test đỏ khi có `.env` |

Rủi ro: hợp nhất vội làm hỏng cả hai. Giảm thiểu: cổng từng tệp, không merge cây thư mục.

### Pha 1 — Chạy thật trên Splunk, đo token (2–3 tuần)

Đây là pha quan trọng nhất, vì mọi thứ khác đều vô nghĩa nếu SPL không chạy.

| Việc | Chi tiết | Nghiệm thu |
|---|---|---|
| 1.1 Dựng Splunk trong container | dữ liệu BOTS v1, ba index tách biệt (`web`, `dns`, `endpoint`) | `docker compose up` cho Splunk sẵn sàng, có README |
| 1.2 Chạy toàn bộ 4 kế hoạch bằng tay | điền `results.json` thật, kèm `approved_by` | 4/4 kế hoạch chạy hết, không lỗi cú pháp |
| 1.3 Sửa SPL hỏng | ghi từng lỗi: tên trường CIM sai, `tstats` sai, `head` sau `stats` vô nghĩa | 0 lỗi cú pháp còn lại; lỗi được ghi thành test hồi quy |
| 1.4 Cắt token đọc schema | lọc trường rác (`date_*`, `_*`, `punct`, `timestartpos`), mặc định chặn còn 5 sourcetype, batch 3 profile × 24 trường | token/lượt giảm ≥ 40% so với mốc đo được ở 1.1; có số trước/sau |
| 1.5 Bỏ hẳn đọc schema khi đã có manifest | chọn manifest theo index như `tune` đã làm, không `fieldsummary` khi manifest khớp | 0 lời gọi `fieldsummary` khi có manifest |
| 1.6 Đo hiệu năng thật | thời gian mỗi truy vấn, số dòng, có chạm trần không | bảng thời gian cho cả 18 truy vấn Log4Shell |

Nghiệm thu pha: kế hoạch chạy được, `verify` nhận kết quả thật và ra một trong bảy quyết định, và ta giải thích được **từng** quyết định bằng dữ liệu.

**Hình 12. Lab cục bộ: Splunk trong container với ba index tách biệt.**

```mermaid
flowchart LR
    D["data/botsv1_eval.sqlite (mount chỉ đọc)"] --> S["Container Splunk (chỉ localhost)"]
    S --> I1["index web"]
    S --> I2["index dns"]
    S --> I3["index endpoint"]
    I1 --> R["Đội chạy: queries.bound.spl"]
    I2 --> R
    I3 --> R
    R --> RJ["results.json"]
```

**Hình 13. Token đọc schema trước và sau khi cắt.** (số sau là ví dụ đúng thứ tự độ lớn, thay bằng số đo thật ở việc 1.1 và 1.4)

```mermaid
xychart-beta
    title "Token đọc schema mỗi lượt (ví dụ)"
    x-axis ["Trước", "Sau khi lọc + chặn sourcetype"]
    y-axis "Token" 0 --> 60000
    bar [55000, 18000]
```

### Pha 2 — Act thật (0,5–1 tuần: phần máy đã có, chỉ còn nối)

| Việc | Chi tiết | Nghiệm thu |
|---|---|---|
| 2.1 Truyền `live_checker` | viết hàm gọi `/services/search/parser` của Splunk lab, truyền vào `commit_act` → `validate_spl`; lỗi mạng thì `unreachable`, không đánh “hợp lệ” | draft chỉ `VALIDATED` khi parser thật nhận; test cho cả nhánh unreachable |
| 2.2 Thêm lệnh CLI `act` | `act --plan … --results …` gọi `commit_act` với `kind` đúng; không để lớp Act chỉ nối được qua pipeline PoC | 3 `kind` (`poc`/`baseline`/`math`) đều gọi được từ CLI |
| 2.3 Đường dẫn backlog | chuyển từ `artifacts/backlog/backlog.jsonl` sang `backlog/hunt_backlog.jsonl` cấp hunt, mỗi hunt một dòng có `plan_id` + `lead` + lý do dừng | grep một `plan_id` ra đủ lịch sử hunt đó |
| 2.4 Gói stakeholder một trang | siết `stakeholder_summary` thành mẫu cố định: phạm vi, đã tìm gì, không thấy gì, cần quyết gì; phải vừa một trang A4 | in thử một trang, không tràn |
| 2.5 IR handoff | `ir/` gồm truy vấn, mẫu, digest, người duyệt, sinh khi `ESCALATE_AFFECTED` | quyết định escalate sinh đủ gói |

Lưu ý: không viết lại `act.py`, chỉ nối và siết mẫu — phần lõi đã đúng hướng (append-only, fail-closed, tách pure/write).

> **⬜ [H14] ẢNH — chèn tại đây**
>
> - **Nội dung ảnh:** mẫu `stakeholder.md` một trang đã điền thử (che tên thật), để thấy gói báo cáo cho người ra quyết định trông thế nào.
> - **Cách lấy:** chạy một hunt thật ở Pha 1, rồi chụp `act/stakeholder.md` sau khi siết mẫu ở việc 2.4.
> - **Chú thích dưới ảnh:** *Hình 14. Gói một trang cho stakeholder: phạm vi, đã tìm gì, cần quyết gì.*
> - **Gợi ý:** phải vừa một trang A4 khi in; đừng để tràn sang trang hai.
> - **Trạng thái:** cần chụp (file đã sinh được, chỉ chưa siết mẫu).

### Pha 3 — Phạm vi và thời lượng thành đầu vào thật (1 tuần)

Hiện `applicability` sinh từ CVE, không từ tài sản của tổ chức; mọi kế hoạch mặc định 14 ngày.

- Thêm `scope.yaml`: dải IP, danh sách host/ứng dụng nội bộ, index đã ánh xạ, cửa sổ mặc định.
- `plan --scope scope.yaml` lọc giai đoạn không áp dụng và ghi lý do.
- `max_duration` tính từ số truy vấn × thời gian ước tính ở Pha 1, chặn kế hoạch vượt ngân sách.
- Nghiệm thu: kế hoạch cho một scope rỗng phải nói "không áp dụng", không sinh 18 truy vấn vô ích.

### Pha 4 — M-ATH: nối bộ phân loại LLM đã có vào một bộ sinh ứng viên (1–2 tuần)

Sửa lại cho đúng hiện trạng: **không cần huấn luyện mô hình, cũng không cần viết bộ phân loại từ đầu.** `judge.py` đã là một bộ phân loại LLM hoàn chỉnh (JSON nghiêm ngặt, đa số phiếu, fail-closed) và `llm.py` đã gọi API thật. Việc của pha này là **bộ sinh ứng viên** và **hợp đồng lead**, không phải nghiên cứu mô hình.

Kiến trúc, hai tầng:

1. **Tầng rẻ, tất định:** một module mới `mathunt/` quét dữ liệu và đề xuất lead có cấu trúc `{lead_id, kind, field, value, count, score, reason}`. Ba nguồn lead, đúng ba thứ mà `act.py` đã chuẩn bị: giá trị hiếm (`rare`), chuỗi hiếm (`rare_sequence` dạng `A->B`), và lệch khỏi đường cơ sở (dùng lại Pha 5).
2. **Tầng đắt, LLM:** gọi chính `judge_run` trên từng lead (hoặc theo lô ≤ 10 lead) — không viết prompt mới, không viết parser mới. Verdict đã có sẵn bốn giá trị, ngưỡng 0,7 đã có sẵn trong luật khuyến nghị.

Việc cụ thể:

| Việc | Chi tiết | Nghiệm thu |
|---|---|---|
| 4.1 Module sinh lead | `src/hunting/mathunt/`; mỗi lead có `score` giải thích được bằng số đếm, không bằng cảm tính | test: lead trên dữ liệu cấy được xếp hạng cao hơn nhiễu nền |
| 4.2 Hợp đồng lead | `pydantic` strict, `kind` thuộc tập đóng khớp `act.py`; sai thì loại như mọi hợp đồng khác | `model_json_schema()` sinh được; lead lạ bị từ chối |
| 4.3 Nối judge | lead → `build_evidence_brief` → `judge_run(votes=3)`; ghi verdict vào báo cáo, **không** đổi `verify` | kết quả M-ATH có verdict + lý do + nhãn advisory |
| 4.4 Chặn leo thang | M-ATH không bao giờ tự `ESCALATE`; muốn escalate thì người biến lead thành PoC/hypothesis và chạy luồng Prepare | test: M-ATH có TRUE_POSITIVE vẫn `human_required` |
| 4.5 Che dữ liệu | bắt buộc `--redact` trên đường M-ATH vì đây là lần đầu dòng log thật đi ra LLM | test: host/user/IP đã che trong prompt |
| 4.6 Hoàn thiện Act | dùng `spl_from_lead` + `backlog_from_math` + `stakeholder_summary(kind="math")` đã có; không viết lại | chạy hết một lượt M-ATH sinh đủ 3 tệp Act |

Ràng buộc: LLM chỉ thấy lead đã lọc và đã che, không thấy toàn bộ log; trần token cứng mỗi hunt; cache theo (băm lead, model).

Nghiệm thu pha: trên tập 200 dòng có nhãn từ BOTS v1, precision ≥ 0,8 ở ngưỡng tin cậy cao, **và** công bố recall — chỉ báo precision là tự lừa. Ghi rõ trong báo cáo đây là phân loại bằng LLM chưa hiệu chỉnh, không phải mô hình đã huấn luyện.

**Hình 11b — luồng M-ATH hai tầng.**

```mermaid
flowchart TD
    A["Dữ liệu trong cửa sổ"] --> B["Tầng rẻ: đếm, hiếm, chuỗi hiếm, lệch baseline"]
    B --> C["Lead có score + reason (≤ 30)"]
    C --> D["judge_run: 3 phiếu, JSON nghiêm ngặt"]
    D --> E{"Verdict đa số"}
    E -->|"TRUE_POSITIVE ≥ 0,7"| F["Đưa lên đầu, advisory"]
    E -->|"không đa số / thấp"| G["INCONCLUSIVE, để người đọc"]
    F --> H["spl_from_lead + backlog_from_math"]
    G --> H
    H --> I["Người quyết định"]
```

### Pha 5 — Săn baseline (1–1,5 tuần: phần lớn là tái dùng Pha 4)

- Dựng đường cơ sở 7–30 ngày cho từng sourcetype: khối lượng, thẻ hiếm, tài khoản hiếm, giờ hoạt động. Dùng chung tầng đếm với 4.1, khác ở chỗ so theo thời gian thay vì theo toàn cửa sổ.
- Báo cáo lệch kèm biên độ; lead được đẩy qua `spl_from_outlier` và `backlog_from_baseline` đã có.
- Người chọn một lệch để biến thành giả thuyết, rồi quay lại luồng Prepare hiện có.

Nghiệm thu: một lệch cấy vào dữ liệu thử phải được phát hiện; chạy trên tuần yên tĩnh phải ra danh sách ngắn đọc được (≤ 20 mục).

### Pha 6 — Vòng tri thức (2 tuần)

- Ghi mọi quyết định của người kèm lý do vào một kho cục bộ.
- Đo tỷ lệ gợi ý LLM được chấp nhận theo model, để chọn model.
- Đo tỷ lệ quy tắc `check` bị vô hiệu hoá có lý do, để biết quy tắc nào quá chặt.
- Nghiệm thu: báo cáo tháng về ba chỉ số trên, không cần LLM để tổng hợp.

## 9. Chỉ số theo dõi

| Chỉ số | Mốc hiện tại | Đích |
|---|---|---|
| FP trên tập benign | 0 / 4,38M (pipeline CDB) | giữ ≤ 1e-5 trên Splunk thật |
| Recall theo pha tấn công | 1 pha (Joomla web) | ≥ 3 pha |
| Quy tắc `check` đạt | 20/20 trên 4/4 PoC | giữ 20/20 trên mọi PoC |
| Truy vấn có literal `grounded` | chưa đo | ≥ 80% truy vấn lõi |
| Token mỗi kế hoạch (`--no-peak`) | 14–17k | ≤ 20k, và giảm ≥ 40% khi có manifest |
| Thời gian ra kế hoạch | ~50–70 giây | ≤ 5 phút |
| Kết quả thiếu người duyệt bị chặn | 100% | giữ 100% |
| Hunt có kết luận cuối do người ghi | chưa đo | 100% |

**Hình 15. Tám chỉ số theo dõi, chia theo nhóm rủi ro, kèm đích.** (ô ghi “chưa đo” khác với “đo ra 0”)

```mermaid
flowchart LR
    subgraph S1["Đặc thù"]
        M1["FP trên benign: 0/4,38M → đích ≤ 1e-5"]
        M2["Thiếu người duyệt bị chặn: 100% → giữ 100%"]
    end
    subgraph S2["Độ phủ"]
        M3["Recall theo pha: 1 pha → đích ≥ 3 pha"]
        M4["Literal grounded: CHƯA ĐO → đích ≥ 80%"]
    end
    subgraph S3["Quy trình"]
        M5["Quy tắc check đạt: 20/20 → giữ 20/20"]
        M6["Kết luận cuối do người ghi: CHƯA ĐO → đích 100%"]
    end
    subgraph S4["Chi phí"]
        M7["Token/kế hoạch: 14-17k → đích ≤ 20k, giảm ≥ 40% có manifest"]
        M8["Thời gian ra kế hoạch: 50-70s → đích ≤ 5 phút"]
    end
```

## 10. Kế hoạch đánh giá

- **Ground truth:** BOTS v1 đã có nhãn thời gian cho Joomla; bổ sung nhãn cho 2 pha nữa từ journal attack-only, ghi rõ pha nào chưa có dữ liệu thay vì suy diễn.
- **Đo hai chiều:** mỗi kế hoạch đo cả FP (trên cửa sổ benign) và recall (trên cửa sổ tấn công). Chỉ báo một chiều là tự lừa.
- **Judge/M-ATH:** hiệu chỉnh ngưỡng trên tập có nhãn; báo cáo ma trận nhầm lẫn, không chỉ độ chính xác.
- **Người thật:** nhờ 2 nhà phân tích chấm 10 kế hoạch mù nguồn gốc (máy hay người), đo mức hữu ích 1–5.
- **Tái lập:** mỗi số liệu phải có lệnh trong README; số không tái lập được thì bỏ khỏi báo cáo.

**Hình 16. Ma trận nhầm lẫn của bộ phân loại M-ATH.** Khung dưới đã đúng hình dạng; điền số thật sau Pha 4, kèm cỡ tập và ngưỡng — thiếu hai số đó thì ma trận không có nghĩa.

```mermaid
flowchart TD
    A["Tập có nhãn từ BOTS v1 — ghi cỡ tập ở đây"] --> B{"Verdict của judge ở ngưỡng tin cậy cao"}
    B -->|"báo có, nhãn có"| TP["TP: điền số"]
    B -->|"báo có, nhãn không"| FP["FP: điền số"]
    B -->|"báo không, nhãn có"| FN["FN: điền số"]
    B -->|"báo không, nhãn không"| TN["TN: điền số"]
    TP --> P["Precision = TP/(TP+FP)"]
    FP --> P
    TP --> R["Recall = TP/(TP+FN)"]
    FN --> R
```

## 11. Nguồn lực và lịch

| Vai | Thời lượng | Ghi chú |
|---|---|---|
| Kỹ sư chính | 10–12 tuần, bán thời gian | Pha 0–3 |
| Quản trị Splunk | 3–5 ngày, rải ở Pha 1 | dựng container, soát SPL, cấp quyền đọc |
| Chuyên gia săn (review) | 2 giờ/tuần | chấm 10 kế hoạch ở mục 10 |
| Tác giả | toàn bộ | chịu trách nhiệm nghiệm thu |

Mốc gộp: Pha 0–1 xong trong 4 tuần; Pha 2–3 trong 3 tuần tiếp; Pha 4–6 là phần mở rộng, chỉ bắt đầu khi Pha 1 đạt nghiệm thu.

## 12. Sổ rủi ro

| Rủi ro | Khả năng | Tác động | Xử lý |
|---|---|---|---|
| Không có Splunk để thử | Trung bình | Cao — chặn cả kế hoạch | container, hoặc hợp đồng với đội có Splunk ngay từ Pha 1 |
| Lõi quá hẹp, recall thấp trên thực tế | Cao | Cao | đo ở Pha 1; nới bằng biến thể tất định (Pha 4), không nới bằng LLM |
| Hợp nhất hai dòng mã thất bại | Trung bình | Trung bình | cổng từng tệp, không merge cây thư mục |
| Prompt injection làm hỏng kế hoạch | Trung bình | Thấp (chỉ mất chất lượng) | giữ nguyên tắc không thực thi đầu ra |
| Cổng duyệt chỉ là hình thức | Cao | Trung bình | mục 10 (chấm mù) + Pha 6 (đo) |
| Chi phí LLM vượt kiểm soát khi thêm M-ATH | Trung bình | Trung bình | trần token cứng, cache, lọc ứng viên trước |
| Duy trì `results/` phình to | Cao | Thấp | quy ước mỗi Pha một thư mục, dọn ở Pha 0.4 |

## 13. Nhật ký quyết định và câu hỏi mở

Đã chốt:

- Không chạy PoC, không kết nối SIEM: giữ ranh giới dữ liệu sạch. Đổi lại chấp nhận không tự kiểm chứng được chất lượng truy vấn.
- Lõi tất định, LLM chỉ gợi ý: giữ được `core_digest` và khả năng chạy `--offline`.
- Dùng PEAK Assistant làm tham khảo, có nhãn, không bắt buộc.
- Ba bảo đảm (độc lập model ở phần quyết định, người quyết từng bước, SPL kiểm hai lần) là điều kiện không thương lượng.

Câu hỏi mở cần trả lời trước Pha 4:

1. `huy` hay `tune` là dòng chính? (khuyến nghị `huy` + cổng adapter)
2. M-ATH dùng LLM từ xa có được phép thấy dòng log đã che không, hay buộc model cục bộ?
3. Ngưỡng chấp nhận recall tối thiểu cho một săn được coi là "đủ tốt" để báo cáo?
4. Có cần ký số kết quả (không chỉ digest) khi đội Execute là bên thứ ba không?
5. Thời hạn lưu `backlog/` và dữ liệu kết quả?

## Phụ lục A — Danh mục hình ảnh

Dùng bảng này để theo dõi việc chèn ảnh. Cột "Trạng thái" phải khớp với ô tương ứng trong thân tài liệu.

| Mã | Vị trí | Nội dung | Trạng thái |
|---|---|---|---|
| H1 | Mục 1 | Luồng một chiều và ba vùng tin cậy | có sẵn |
| H2 | Mục 2 | Ảnh chụp đầu `plan.md` thật | cần chụp |
| H3 | Mục 3.1 | Sơ đồ bốn pha PEAK, tô đậm Prepare | cần vẽ |
| H4 | Mục 4 | Sơ đồ ranh giới tin cậy | cần vẽ |
| H5 | Mục 5 | Bảng đe dọa trực quan hóa | cần vẽ |
| H6 | Mục 6.1 | Khối S3 trong `core.py` | cần chụp |
| H7 | Mục 6.3 | Bước cổng người trong `RUNBOOK.md` | cần chụp |
| H8 | Mục 6.5 | Dòng kết quả `check` 20/20 | cần chụp |
| H9 | Mục 6.6 | Biểu đồ token theo cấu hình | cần vẽ |
| H10 | Mục 6.7 | FP trên tập benign và timeline pha Joomla | cần vẽ |
| H11 | Mục 7 | Ma trận khoảng trống so với PEAK | cần vẽ |
| H12 | Pha 1 | Sơ đồ container lab | cần vẽ (sau 1.1) |
| H13 | Pha 1 | Biểu đồ token trước/sau | cần vẽ (chưa có số) |
| H14 | Pha 2 | Mẫu `stakeholder.md` đã điền | cần làm (chưa tồn tại) |
| H15 | Mục 9 | Dashboard 8 chỉ số | cần vẽ |
| H16 | Mục 10 | Ma trận nhầm lẫn M-ATH | cần đo (sau Pha 4) |

Quy ước khi hoàn thiện:

1. Ảnh chụp màn hình: cắt bỏ thanh công cụ, che đường dẫn tuyệt đối và tên máy thật.
2. Ảnh vẽ: nền trắng, chữ đen, cỡ chữ đủ đọc khi in A4; không dùng màu làm thông tin duy nhất.
3. Mọi ảnh phải có chú thích `*Hình N. …*` và được nhắc tới ít nhất một lần trong văn bản phía trên.
4. Ảnh `cần đo` chưa có số thì để ô trống, không vẽ số giả.

## Phụ lục B — Bản đồ tệp

| Đường dẫn | Vai trò |
|---|---|
| `src/hunting/intel/` | thu NVD/GitHub, `http.py` allow-list 3 host, `extract.py` trích dấu vết |
| `src/hunting/plan/core.py` | lõi tất định S1/S2/S3 |
| `src/hunting/plan/safety.py` | `check_spl`, `lint_bound`, luật tiến trình cha, `spl_literal` |
| `src/hunting/plan/build.py` | ghép lõi + gợi ý LLM, sửa tối đa 3 lượt, nhãn `grounded` |
| `src/hunting/plan/runbook.py` | sinh `RUNBOOK.md` |
| `src/hunting/plan/verify.py` | 7 quyết định, pivot |
| `src/hunting/plan/conformance.py` | 20 quy tắc quy trình + fuzz |
| `src/hunting/plan/digest.py` | `core_digest`, `plan_digest` |
| `src/hunting/plan_cli.py` | lệnh `plan|bind|verify|check|schema` |
| `pocs/`, `src/hunting/poc/`, `src/hunting/adapters/cdb_adapter.py` | pipeline Execute cũ trên SQLite |

## Phụ lục C — Lệnh thường dùng

```bash
.venv/Scripts/python.exe main.py plan --cve CVE-2021-44228 --min-stars 500 --offline
.venv/Scripts/python.exe main.py plan --cve CVE-2021-44228 --min-stars 500 --no-peak
.venv/Scripts/python.exe main.py check --plan <dir>/plan.json --fuzz 300
.venv/Scripts/python.exe main.py bind --plan <dir>/plan.json --map web=<idx> --earliest <ISO> --latest <ISO>
.venv/Scripts/python.exe main.py verify --plan <dir>/plan.json --results results.json
.venv/Scripts/python.exe -m pytest tests -q
```

## Phụ lục D — Thuật ngữ

| Từ | Nghĩa trong tài liệu |
|---|---|
| Core / lõi | Phần kế hoạch do mã dựng, không phụ thuộc model, quyết định `verify` |
| LLM suggestion | Gợi ý có nhãn, người chấp nhận từng cái, không quyết định |
| `core_digest` | Băm phần lõi; bằng nhau nghĩa là cùng tình báo |
| `plan_digest` | Băm toàn kế hoạch đã duyệt; kết quả phải chép lại |
| Coverage probe | Truy vấn kiểm tra nguồn có dữ liệu; rỗng ở đây chứng minh thiếu dữ liệu, không chứng minh sạch |
| M-ATH | Model-Assisted Threat Hunting: săn có mô hình hỗ trợ xếp hạng/phân loại |
| Baseline hunting | Săn dựa trên lệch khỏi đường cơ sở đã dựng |
