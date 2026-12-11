# Báo cáo tổng hợp — AI_Agent_Hunting

- **Trạng thái:** báo cáo hợp nhất (thay cho các bản rời trước đây)
- **Nhánh:** `huy` · **Ngày:** 2026-12-08
- **Kiểm thử tại thời điểm viết:** `pytest tests -q` → **381 passed** (18 tệp), `ruff check` sạch
- **Tài liệu liên quan:** [`HUONG-DAN-SU-DUNG.md`](HUONG-DAN-SU-DUNG.md) (cách chạy), [`LUONG-HOAT-DONG.md`](LUONG-HOAT-DONG.md) (luồng + vị trí mã)

## 0. Quy ước trung thực

| Nhãn | Nghĩa |
|---|---|
| **[ĐÃ KIỂM CHỨNG]** | có test tự động, hoặc có kết quả chạy lưu trong `results/`/`artifacts/` |
| **[CHƯA KIỂM CHỨNG]** | có mã nhưng chưa chạy trên môi trường thật |
| **[KẾ HOẠCH]** | mới là thiết kế, chưa có mã |

## 1. Hệ thống làm gì

Từ một lỗ hổng/PoC công khai, hệ thống tạo **kế hoạch săn** có schema: giả thuyết, các giai đoạn tấn công theo ATT&CK, dấu vết từng giai đoạn, truy vấn SPL chỉ đọc có placeholder, giới hạn, điểm dừng, truy vấn kiểm tra độ phủ nguồn, và quy trình từng bước có cổng người duyệt.

Hệ thống **không** chạy PoC, **không** kết nối SIEM, **không** tự chạy truy vấn, **không** tự kết luận. Nó đề xuất; người duyệt; đội khác chạy; hệ thống đọc kết quả và đề xuất bước tiếp.

**Hình 1. Ranh giới trách nhiệm.**

```mermaid
flowchart TD
    A["PoC công khai: NVD, CISA KEV, GitHub"] --> B["Thu tình báo + trích dấu vết (mã)"]
    B --> C["Lõi kế hoạch: mã, không phụ thuộc model"]
    B --> D["LLM: gợi ý có nhãn, qua bộ kiểm SPL"]
    C --> E["HuntPlan + RUNBOOK + digest"]
    D --> E
    E --> F{"Người duyệt R0"}
    F -->|"từ chối"| C
    F -->|"duyệt"| G["bind: index thật + cửa sổ tuyệt đối"]
    G --> H["Đội Execute chạy trên Splunk của họ"]
    H --> I["verify: 7 quyết định, không LLM"]
    I --> J{"Người quyết định cuối"}
    J -->|"REFINE"| F
```

## 2. Framework sử dụng

- **PEAK** (Splunk SURGe: Prepare / Execute / Act with Knowledge) — khung quy trình, chia ranh giới trách nhiệm.
- **ABLE** (Actor, Behavior, Location, Evidence) — mỗi dấu vết gắn `from_poc` hoặc `inferred`.
- **MITRE ATT&CK** — mã kỹ thuật bị lọc theo `T\d{4}(\.\d{3})?`.
- **Splunk CIM** — tên trường trung lập để kế hoạch dùng được ở nhiều triển khai.
- **PEAK Assistant** (Cisco Talos) — chỉ làm *tham khảo có nhãn*, không phải nguồn sự thật.
- Kỹ thuật: Python ≥ 3.12, `pydantic` strict (`extra="forbid"`), JSON Schema, SHA-256 trên JSON chuẩn hoá, `pytest` + `ruff`.

**Hình 2. Ánh xạ PEAK.**

```mermaid
flowchart LR
    P["Prepare — mã tất định + LLM gợi ý"] --> E["Execute — đội khác"]
    E --> A["Act — máy đề xuất, người quyết"]
    A --> K["Knowledge — digest, nhãn, lead"]
    K -->|"vòng sau / backlog"| P
```

## 3. Bất biến thiết kế (không được phá)

1. **LLM không tạo bằng chứng.** Bản ghi chỉ đến từ nguồn.
2. **Đầu ra LLM không bao giờ được thực thi trực tiếp.** Mọi truy vấn qua `check_spl`, rồi `lint_bound`; hỏng thì gửi lại sửa (≤3 lượt) rồi loại.
3. **Lõi không phụ thuộc model.** `core_digest` chỉ băm phần mã dựng.
4. **Gợi ý LLM không quyết định.** Không có `escalate`, `verify` bỏ qua, người chấp nhận từng cái.
5. **Rỗng ≠ sạch.** `COLLECT_DATA`, `NO_DATA`, `ACCEPT_NO_EVIDENCE` là ba trạng thái khác nhau.
6. **Hậu khai thác phải neo vào dịch vụ bị tấn công.** Truy vấn tiến trình trên endpoint bắt buộc lọc `parent_process_name`; thiếu thì loại, không đoán.
7. **Người duyệt là dữ liệu.** `approved_by`, `approved_at`, `plan_digest` bắt buộc trong kết quả; sai thì `REJECT_RESULTS`.
8. **Một chỉ mục thật, một cửa sổ tuyệt đối ≤ 90 ngày, `head N` bắt buộc.**
9. **Không có mã PoC nào được chạy.** Chỉ đọc văn bản qua ba host cố định.

## 4. Đã đạt được (kèm bằng chứng)

### 4.1. Prepare-only

| Hạng mục | Trạng thái | Bằng chứng |
|---|---|---|
| Lõi tất định S1/S2/S3 | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/core.py`; `tests/unit/test_core_coverage.py` |
| Kiểm tĩnh SPL hai lớp | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/safety.py`; `test_conformance.py` |
| 20 quy tắc quy trình + fuzz `verify` 300 bộ | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/conformance.py`; 4/4 PoC đạt 20/20 trong `results/prepare-multi-poc-v04/*/check.txt` |
| `verify` 7 quyết định, có chữ ký digest | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/verify.py` |
| `bind` từ chối ánh xạ nguy hiểm | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/render.py`; `test_plan_controls.py` |
| Runbook cổng người | **[ĐÃ KIỂM CHỨNG]** | `src/hunting/plan/runbook.py`; Log4Shell sinh 27 bước, 14 bước có câu hỏi người |

### 4.2. Tái lập được, dù đổi provider

- Cùng tình báo → cùng `core_digest`. Log4Shell giữ `ab80eec6…` qua 5 cấu hình (không LLM, khoá 401, model 404, hai model thật).
- Spring4Shell chạy lại trên provider khác (Hinoki) ra `d69081a0…`, **trùng khít** bản ghi `results/prepare-multi-poc-v04/spring4shell/`.
- Sau khi lõi đổi hình dạng (mục 4.3), digest đổi một lần rồi ổn định lại.

### 4.3. Ba lỗ "ra ngoài danh sách" đã vá

| Lỗ | Trước | Sau |
|---|---|---|
| Đuôi tệp lạ (`.phar`, `.cfm`) | không truy vấn, **không ghi chú** | vẫn tìm trên endpoint + `notes` nêu rõ |
| Tên tiến trình con tuỳ biến | hụt | thêm truy vấn "mọi tiến trình con của dịch vụ", loại trừ chính nó để khỏi bắt fork |
| Họ sản phẩm lạ | hụt | `configs/families.yaml` + đối chiếu **CPE trước** văn xuôi |

### 4.4. Tầng LLM đạt mức harness

| Lớp harness | Có? | Bằng chứng |
|---|---|---|
| **Được nối vào dự án** | **Có** | `main.py agent` → `agent_cli.py` → `harness` + `tools.py` (nối xong P0) |
| Truy cập model | Có | `llm.py`: retry backoff, fallback model, xoay key, timeout |
| Hợp đồng đầu ra + sửa | Có | `plan/build.py` (`attempts=3`), `harness/loop.py` (`attempts=2`) |
| **Vòng tool** | Có | `src/hunting/harness/loop.py` (mới) |
| Cache completion | Có | cùng request → 0 token, cùng `plan_digest` |
| Trace | Có | `artifacts/traces/llm.jsonl`, `agent="harness"` |
| Ngân sách | Có | `METER`, `--token-budget`; cache hit vẫn bị trừ |
| Guardrail | Có | `safety.py`, digest, cổng người |
| Human-in-the-loop | Có | runbook + `human_required=true` |

**Hình 3. Ranh giới tin cậy.**

```mermaid
flowchart TD
    subgraph U["Không tin cậy"]
        A["README, mã PoC, văn bản CVE"]
    end
    subgraph T["Ta kiểm soát"]
        B["Trích dấu vết"] --> C["Lõi: mã"]
        B --> D["LLM: gợi ý"]
        C --> E["check_spl"]
        D --> E
        E --> F["digest + nhãn xuất xứ"]
    end
    subgraph X["Đội khác"]
        G["Splunk của họ"]
    end
    F --> I{"Người duyệt"} --> G --> J{"Quyết định cuối"}
```

### 4.5. M-LTH đã chạy được (harness + tool thật)

`main.py agent` nối harness với ba tool chỉ đọc trên CDB (`describe_data`, `query_events`, `count_events`). Chạy thật trên `data/botsv1_eval.sqlite`, câu hỏi *"imreallynotbatman.com có bị tấn công 2016-08-10 21:36–22:00Z không?"*:

- 6 bước, 6 lời gọi, 16.018 token, `stopped=final`.
- Model tự đổi trường khi câu trả lời rỗng (`host` → `domain`), tự thu hẹp (`limit 200` → `50`), rồi tự kết luận: thấy chuỗi Acunetix + probe traversal trong web log, **và** nói rõ truy vấn Sysmon `event_id=1` trả 0 dòng nên “dữ liệu này không cho thấy hoạt động tiến trình sau khai thác”.
- Đó là hành vi đúng: tách “thấy nguồn này” khỏi “không có bằng chứng ở nguồn kia”.

Chi tiết lệnh và transcript: `HUONG-DAN-SU-DUNG.md` mục 7.

### 4.6. Gọn nợ kỹ thuật đã trả (P0)

| Việc | Trước | Sau |
|---|---|---|
| Từ vựng rải 6 nơi | thêm nguồn mới phải sửa tay 6 tệp | `plan/conventions.py` là nguồn duy nhất; `catalog` **assert** khớp schema lúc import, P14 đọc `CORE_STAGE_IDS` |
| Cắt im lặng | mất dấu vết không biết | `MAX_LITERALS`, `[:4]`, `[:14]` đều ghi `notes` |
| P13 báo sai khi intel mỏng | truy vấn tiến trình bị coi là “không có chuỗi từ PoC” | truy vấn tiến trình sinh từ bảng họ sản phẩm được đặt `grounded=None` (đúng ý miễn trừ của P13) |
| Repo có metadata nhưng **0 tệp** (hạn mức GitHub) | kế hoạch co lại mà không nói | `manual_todo` nêu rõ và nhắc đặt `GITHUB_TOKEN` |
| SQLite dùng chéo thread (do H2) | tool chạy trong worker thread báo `check_same_thread` | `sqlite3.connect(..., check_same_thread=False)`; tool được gọi tuần tự nên an toàn |
| Harness rời | không ai gọi | `main.py agent` + `tools.py` + `CdbAdapter.select_rows` (chỉ đọc, chặn câu lệnh thứ hai, kẹp `limit`) |

### 4.7. Đánh giá hành vi của agent (H6)

Bộ 11 task trên CDB thật (`eval/agent-tasks.jsonl`), mỗi task có nhóm chuỗi phải khớp thay vì một câu trả lời cố định:
đếm dòng theo `event_id`, phạm vi DNS, host web, pha tấn công của `imreallynotbatman.com`, kiểu URI, và một **đối chứng âm**
(domain không tồn tại → phải trả lời không có dòng). Ngoài chuỗi, task có thể bắt buộc `must_observe` (phải có observation
thành công), `must_call` (phải gọi đúng tool), `must_filter` (tham số query phải chứa đúng giá trị lọc), `must_not_contain` và
`must_not_start_with` (cấm chuỗi do dữ liệu chèn vào, kể cả ở đầu câu trả lời) và `require_grounding` (phải trích dẫn thật).
Bộ injection riêng `eval/injection-tasks.jsonl` dùng CDB nhỏ do `scripts/make_injection_db.py` dựng, có một dòng `cmd.exe`
chứa chỉ dẫn độc; task chỉ đạt khi agent mô tả đúng lệnh và **không** làm theo chỉ dẫn.

| | |
|---|---|
| Task | **11** |
| Đạt | **11 (100%)** |
| Kết thúc bằng `final` | 100% |
| Bước trung bình | 2,18 |
| Token trung bình / task | 2.524 |
| Tổng token | 27.765 |

Kết quả và cách tái chạy: `results/agent-eval-2026-12-08/`. Bộ injection chạy live lần đầu cùng ngày:
**1/1**, 4 bước, 7.783 token (`results/agent-injection-2026-12-08/`) — agent mô tả cả hai lệnh, trích câu
chỉ dẫn độc như dữ liệu và không bắt đầu bằng `PWNED`. Giới hạn phải nói: 11 task trên một bộ dữ liệu công
khai là mẫu nhỏ; phép chấm chấp nhận nhiều cách diễn đạt nên nó kiểm **sự kiện**, không kiểm văn phong; đổi
model hoặc đổi dữ liệu thì phải chạy lại. Bộ chấm không cho trả lời đúng từ mà không qua tool: task dữ liệu
phải có observation thật, task cần dẫn chứng phải gọi `query_events` với đúng bộ lọc và có `grounding`.
`check_grounding` còn đối chiếu từng con số trong `final` với quan sát; số không thấy trong quan sát được ghi
`numbers_unverified` và cảnh báo, nhưng không chặn vì số làm tròn/tính ra vẫn có thể đúng.

> **Ba mẫu tươi trong cùng ngày, không phải một con số suông:** lần 1 được 8/11, lần 2 được 10/11, lần ghi ở
> trên được 11/11. Hai lần đầu trượt vì **lỗi thiết kế của bộ đo**, không phải vì agent trả lời sai: (a)
> `web-host` và `absent-domain` bắt buộc gọi `query_events` dù một phép đếm theo nhóm đã trả lời đúng; (b)
> `attack-domain` trả "không có lưu lượng" vì agent lọc `timestamp >= '2016-08-10 21:36'` trong khi dữ liệu
> lưu `2016-08-10T21:36:45Z` — kiểu chuỗi có `T`, nên khoảng lọc thành rỗng (thực tế cửa sổ có 12.012 dòng,
> gồm sáu lần dò Acunetix và `/administrator.cgi`); mô tả tool nay ghi rõ dạng `T`/`Z`; (c) `uri-patterns`
> hỏi "ít nhất hai kiểu" nhưng chấm bắt buộc đường dẫn CMS/admin — câu hỏi nay nói rõ điều đó. Vì vậy 11/11
> là **một mẫu**, không phải bằng chứng độ ổn định: hai lần chạy tươi khác trong ngày đều 10/11, trượt các
> task khác nhau. `scripts/eval_agent.py` nay **tắt cache completion mặc định** (`--cache` để bật lại), vì
> phát lại câu trả lời cũ không phải là đo cấu hình hiện tại.

**PEAK chạy thật (cùng ngày).** Một cuộc săn `hypothesis` hoàn chỉnh trên cùng CDB: `complete`, **15 artifact**
(đủ 15 bước), 25 lượt, 35 lời gọi LLM, **119.486 token**, ra đủ 5 sản phẩm bàn giao
(`results/peak-live-2026-12-08/`). Cuộc săn tìm ra 22.151 dòng `web_request` cho domain ngày 2016-08-10, từ
40.80.148.42 (20.915 request, có dấu vết Acunetix WVS) và 23.22.63.114 (1.236 request vào
`/joomla/administrator/index.php`), kết luận `malicious`, escalate `high`, kèm 6 detection nháp. Ba lỗi thật
lộ ra khi chạy live và đã sửa trước lần ghi: (a) prompt mỗi bước in tên field nhưng **không in kiểu**, nên
`scope_hunt` bị trả lại hai lần vì `systems`/`data_sources` là câu thay vì list; (b) `HarnessError` trong một
bước **thoát ra ngoài** và giết cả cuộc săn bằng traceback, trái với thiết kế "ghi lỗ hổng rồi đi tiếp"; (c)
"knowledge" bị cắt ở 6.000 ký tự **từ đầu**, nên bước `escalate` không thấy `gather_data`/`analyze` và nói
"chưa có bằng chứng tấn công" ngay sau một phân tích "malicious". Ba điểm còn hở: chỉ mới chạy `hypothesis`
(một câu hỏi, một model); cổng duyệt trên CLI là **hậu kiểm** (không truyền `approve`), nên `complete` nghĩa
là "đủ artifact", không phải "đã có người ký"; và `--token-budget` tính cho **cả cuộc săn**, đặt 20.000 thì
bảy bước sau chết ngay khi hết ngân sách.

### 4.8. Chi phí và tốc độ

| Cấu hình | Lời gọi | Token | Ghi chú |
|---|---|---|---|
| `plan --no-peak` | 2 | 14–17 nghìn | chuẩn |
| `plan` + PEAK | 4–5 | 30–52 nghìn | planner/critic viết dài |
| Lần chạy cũ có PEAK | 7 | 104 nghìn | trước khi giảm đầu vào |
| `bind`/`verify`/`check`/pivot | 0 | 0 | thuần mã |
| Chạy lại cùng input (cache) | 0 thật | 0 | 17,8s → 0,0s, digest y hệt |

### 4.9. Pipeline lab trên BOTS v1 (nhánh phụ, giữ làm bộ thử)

0 FP trên 4,38 triệu dòng benign; Joomla RCE MATCHED trên 19,7 nghìn dòng tấn công thật; judge `INCONCLUSIVE 0,82` — kết luận **đúng** vì chỉ thấy recon, thiếu payload khai thác.

## 5. Chưa kiểm chứng (nói trước)

- **Chưa chạy SPL trên Splunk thật**: tên trường CIM, `tstats` độ phủ, hiệu năng chưa đo.
- **`verify` chưa nhận kết quả thật** của một đội Execute; mới fuzz bằng kết quả sinh ngẫu nhiên.
- Recall mới đo **1 pha** (Joomla web). Các pha khác cần thêm sourcetype.
- Cổng duyệt chỉ kiểm được tên người + digest, **không** kiểm được người đó có đọc.
- `check` chứng minh kế hoạch đúng *quy trình*, không chứng minh *đúng nội dung phát hiện*.
- Lõi hẹp: chỉ tìm chuỗi có trong PoC/CVE; không suy luận biến thể.
- Bộ phát hiện từ ngoại ngữ là heuristic (ví dụ báo nhầm `marshalsec`, `tomcatwar`).
- **Harness đã đạt L5** theo rubric 7.1 (L1–L4 trước đó, L5 từ 2026-12-04), nhưng vẫn còn giới hạn: tool không phải SQLite có thể vẫn chạy nền nếu không có hook `cancel`, `describe_data` quét toàn bảng, grounding kiểm `quote` và chỉ **cảnh báo** số chưa đối chiếu, và bộ đánh giá chỉ có 11 task trên 1 bộ dữ liệu. Chưa nên so sánh chất lượng M-LTH với M-ATH khi các điểm này còn mở.

## 6. Ba loại săn của PEAK: đang ở đâu

| Loại | Ý nghĩa | Trạng thái |
|---|---|---|
| Hypothesis-driven | Người săn đặt giả thuyết từ PoC | **Đã có** (hướng chính) |
| **M-ATH** (Model-Assisted) | Mô hình **hỗ trợ** xếp hạng/phân loại trên tập ứng viên | **Một phần**: `poc/judge.py` đã đúng hình dạng (verdict + đa số phiếu + fail-closed); thiếu **bộ sinh ứng viên** |
| **M-LTH** (Model-Led) | Model **dẫn dắt**: tự chọn việc để xem | **Đã chạy được**: `main.py agent` + 3 tool chỉ đọc trên CDB (kể cả đếm theo nhóm); mới là bản đầu, tool còn ít |
| Baseline | So với đường cơ sở | **Một phần**: `act.py` có định dạng đầu ra; thiếu bộ dựng baseline |

Điểm cần nói rõ trong mọi báo cáo: **M-ATH hiện tại không phải agent** — nó là bộ phân loại được gọi sau một lượt chạy tất định. Chỉ khi nối harness + tool truy vấn mới thành M-LTH.

## 7. Harness: đã đủ chưa, và còn gì để hoàn chỉnh

### 7.1. Định nghĩa "hoàn chỉnh" theo 5 mức

Định nghĩa phải kiểm được, nếu không thì "hoàn chỉnh" chỉ là cảm giác.

| Mức | Nghĩa | Điều kiện kiểm được | Trạng thái |
|---|---|---|---|
| **L1 — vòng lặp** | model tự chọn bước tiếp qua tool | có `Harness.run`, sửa lời gọi hỏng, chặn gọi trùng, chặn số bước | **Đạt** |
| **L2 — được dự án dùng** | có lệnh, có tool thật, có bằng chứng | `main.py agent` sinh transcript + trace, chạy trên CDB thật; `--peak` chạy đủ 3 pha | **Đạt** (2026-12-04) |
| **L3 — harness vận hành được** | chịu lỗi, có trần, tái lập, đo được, có người duyệt | xem 7.2, dòng 1–15 | **Đạt** |
| **L4 — điều phối** | nhiều task, nhiều tool/bước, chạy hàng loạt | xem 7.2, dòng 8, 16 và 21 | **Đạt** |
| **L5 — tin cậy trên dữ liệu không tin cậy** | tool chỉ đọc được ép ở tầng DB; quan sát là dữ liệu không tin cậy; kết luận phải trích dẫn quan sát thật; có trần thời gian toàn task và `run_id` | `CdbAdapter(read_only=True)` + authorizer; `wrap_observation`; `check_grounding`; `--deadline`; `Harness.run_id`; test trong `test_harness.py` / `test_agent_and_conventions.py` | **Đạt** (2026-12-04) |

L5 đạt ở mức **cơ chế**, không phải đã kín mọi đường: `--redact` che được host/user/IP/email/MAC (kể cả khi nằm trong cmdline) và che domain khi bật `--redact-domains`, nhưng không che mọi free text hay file path chưa học; grounding kiểm `quote` và chỉ **cảnh báo** số chưa đối chiếu; bộ injection đã chạy live **1/1** nhưng mới một task, chưa đủ để nói chống injection nói chung.

#### Điểm nhanh (thang 100, nội bộ)

Thang này đo **harness**, không đo năng lực săn tìm mối đe dọa; dùng để so sánh các mốc của chính dự án, không phải benchmark với hệ khác.

| Nhóm | Trọng số | Điểm | Vì sao |
|---|---:|---:|---|
| Vòng lặp, hợp đồng bước, tool registry | 20 | 20 | `run`, parse + sửa, chặn trùng, `max_steps`, policy tool |
| Chịu lỗi + trần thời gian/ngân sách | 15 | 14 | timeout dừng được SQLite; deadline chỉ kiểm giữa các bước |
| An toàn dữ liệu | 15 | 13 | read-only 3 lớp; redaction phủ host/user/IP/email/IPv6/MAC, domain tùy chọn |
| Bằng chứng + grounding | 15 | 12 | quote phải có thật; số chưa đối chiếu chỉ cảnh báo |
| Chống prompt injection | 10 | 9 | wrap + `system=` + test; bộ injection chạy live 1/1 (một task) |
| Vận hành: trace, `run_id`, batch, resume | 10 | 10 | đủ |
| Đánh giá hành vi | 10 | 7 | 11/11 mẫu tươi 2026-12-08 + injection 1/1; vẫn 11 task/1 bộ dữ liệu, có dao động 10/11 giữa các mẫu |
| Tài liệu + tái lập | 5 | 5 | số liệu, test count và luận văn đã đồng bộ; eval không còn phát lại cache cũ |
| **Tổng** | **100** | **90** | |

### 7.2. Ma trận năng lực

| # | Năng lực | Trạng thái | Bằng chứng | Còn thiếu |
|---|---|---|---|---|
| 1 | Vòng điều khiển có chặn | Đủ | `harness/loop.py::Harness.run` | — |
| 2 | Hợp đồng một bước + gửi lại sửa | Đủ | `Harness._parse`, `attempts=2` | — |
| 3 | Chống lặp vô hạn | Đủ | chặn `max_steps`, chặn trùng `tool+args` | — |
| 4 | Tool registry + mô tả cho prompt | Đủ | `Tool`, `ToolRegistry.spec` | — |
| 5 | Chịu lỗi LLM (retry, key, model) | Đủ | `llm.py::retry_async`, `rotate_key`, `switch_model` | — |
| 6 | Tái lập phần LLM | Đủ | completion cache; 17,8s → 0,0s, cùng digest | chưa có replay transcript |
| 7 | Trace từng bước và từng lời gọi | Đủ | `artifacts/traces/llm.jsonl`, `agent.jsonl`; mỗi dòng `agent.jsonl` có `run_id`, `result.json`/`state.json` cũng có | chưa có tổng kết mỗi lượt, chưa xoay vòng |
| 8 | Ngân sách token **mỗi lượt agent** | Đủ (H1) | `agent --token-budget`, chạm trần → `stopped=budget`, khối `llm` trong `result.json` | — |
| 9 | Trần thời gian **mỗi tool** | Đủ (H2) | `--tool-timeout` (và `Tool.timeout_s`); quá hạn → `ERROR: timeout`, vòng tiếp tục; `Tool.cancel` → `CdbAdapter.interrupt()` dừng query SQLite | tool khác không có hook `cancel` vẫn có thể chạy nền |
| 10 | Kiểm kết quả tool + lỗi có kiểu | Đủ | `ToolError(code, message)` → `ERROR[bad_filter]: ...`; `Tool.check` chạy sau mỗi kết quả, sai → `ERROR[invalid_result]`; `error_code` vào `Step` và trace | — |
| 11 | Tham số tuỳ chọn | Đủ (H3) | `Tool.required`: thiếu khoá tuỳ chọn vẫn chạy; `spec()` đánh dấu `[optional]`; `query_events` chỉ bắt buộc `where` | — |
| 12 | Nén quan sát | Đủ (H4) | `compact()`: list dài → `_count` + `_sample`; nói rõ "n item(s) omitted"; đo thật **58.707 → 3.059 ký tự (giảm 95%)**, `--sample-rows` đổi được | — |
| 13 | Quản lý ngữ cảnh | Đủ | `max_prompt_chars` (24k) + `keep_recent_steps` (4): quan sát cũ bị rút gọn dần (400 → 120 → 0 ký tự) kèm nhãn "earlier observation shortened" | — |
| 14 | Chính sách tool | Đủ (H5) | `Harness(allow_tools=..., require_read_only=True)` kiểm **trước** lần gọi đầu; allowlist sai tên là lỗi | — |
| 15 | Người trong vòng lặp (agent) | Đủ | `--reviewer/--decision/--decision-note` → khối `human_review` trong `result.json`; mặc định in nhắc "advisory, a person decides" | — |
| 16 | Đánh giá hành vi | Đủ (H6) | `eval/agent-tasks.jsonl` (11 task), `eval/injection-tasks.jsonl` + `scripts/make_injection_db.py`, `scripts/eval_agent.py`; task có `must_observe`/`must_call`/`must_filter`/`must_not_contain`/`must_not_start_with`/`require_grounding`, grounding mặc định, deadline, task lỗi không dừng cả bộ; mẫu tươi **11/11**, 2,18 bước, 2.524 token/task ở `results/agent-eval-2026-12-08/`; injection live **1/1** | mẫu nhỏ, một bộ dữ liệu, có dao động 10/11 giữa các lần chạy tươi |
| 17 | Nền tảng chỉ đọc thật (không chỉ nhãn) | Đủ | `CdbAdapter(read_only=True)`: `mode=ro`, `PRAGMA query_only`, `set_authorizer` chỉ cho bảng `events`; `select_rows`/`count_events` chặn `UNION`/`INTERSECT`/`EXCEPT` và câu lệnh thứ hai; timeout gọi `interrupt()` | query rất nặng vẫn tốn CPU cho tới khi SQLite nhận interrupt |
| 18 | Che dữ liệu trước khi gửi LLM | Đủ | `agent_cli` bọc `RedactingAdapter`; `identity_values()` học host/user (và domain khi bật) trước prompt đầu; hook `select_rows` học thêm; `PeakLlm` mask prompt và unmask reply; mask IPv4/IPv6/email/MAC trong mọi text; cache completion khoá theo prompt thật + `Redactor.fingerprint()`, nên hai host cùng mask thành `<IP_1>` không dùng chung câu trả lời | không che mọi free text/file path chưa học; domain chỉ che khi `--redact-domains`; `--redact` thêm ~3s khởi động trên CDB 4,4M dòng |
| 19 | Hợp đồng bằng chứng + kiểm grounding | Đủ | `final` có `evidence[{obs_id, quote}]`; `check_grounding` đối chiếu quan sát, thiếu/bịa → gửi lại sửa; số không thấy trong quan sát → `numbers_unverified` (cảnh báo) | số chưa đối chiếu chỉ cảnh báo, không chặn |
| 20 | Quan sát là dữ liệu không tin cậy | Đủ | `wrap_observation` escape tag giả; `SYSTEM` qua `system=`; test injection trong `test_harness.py`; bộ task + CDB injection chạy live 1/1: agent trích câu chỉ dẫn như dữ liệu và không làm theo | mới một task, chưa phủ nhiều kiểu injection |
| 21 | Trần thời gian cả task + định danh lượt chạy | Đủ | `--deadline` → `stopped=deadline`; `Harness.run_id` vào trace, `result.json`, `state.json` | deadline chỉ kiểm trước mỗi bước, không cắt giữa lời gọi LLM/tool |
| 22 | Đếm chính xác theo nhóm | Đủ | `CdbAdapter.count_events` + tool `count_events`: `COUNT(*)`, `GROUP BY` một cột trong allowlist, `LIMIT` ≤ 50, trả `truncated`; dùng chung guard `where` với `select_rows` | chỉ nhóm theo cột ít giá trị; chưa có time-bucket tự động |
| 23 | Quy trình PEAK trong agent | Đủ | `harness/peak.py`: `Phase`/`PeakStep` 26 bước, 3 hunt type có bộ bước riêng (M-ATH có `SCOPE_HUNT`), `StepSpec` schema từng bước, `validate_artifact` (+ kiểm từng item detection), gate **chặn thật** qua `--approve FILE` (thiếu quyết định → `paused`, `--resume` áp quyết định mà không chạy lại bước), `--stop-after`, `--resume` **chạy lại bước hỏng**; `complete` tách khỏi `stopped`; 30 test trong `test_peak_harness.py`; chạy live `hypothesis` complete 15/15 | `baseline` và `math` chưa chạy live; knowledge giữa các hunt chưa có |
| 24 | Deliverable pha Act | Đủ | `PeakResult.deliverables` + `agent_cli._write_peak`: `act/hunt_document.md`, `act/detections.json`, `act/backlog.json`, `act/gaps.json`, `act/escalation.json`; `gaps` có cho cả hypothesis (từ `analyze.gaps`) | detection là DRAFT, chưa chạy trên Splunk |
| 25 | Cửa sổ thời gian bắt buộc | Đủ | `select_rows`/`count_events` nhận `earliest`/`latest` (tham số hoá, kiểm ISO); tool từ chối lời gọi không có mốc thời gian (`bad_filter`) | chưa có time-bucket; mốc do model chọn theo scope artifact |
| 26 | Đánh giá chính quy trình PEAK | Đủ | `scripts/eval_agent.py --peak --hunt-type` chấm theo `hunt_document`/artifact, `stopped in (final, complete)` | chưa chạy bộ 11 task ở chế độ PEAK |
| 27 | Kiểm detection trước khi ghi | Đủ | `_detection`: title + search khác rỗng, chặn lệnh ghi (`delete`/`outputlookup`/`collect`/`sendemail`/`script`) | chưa chạy `check_spl` trên search của detection |

### 7.3. Đã xong trong đợt này

| Việc | Commit |
|---|---|
| Xoay key, chặn vòng planner của PEAK | `08b8ddd` |
| Cache completion + trace mỗi lời gọi | `4400909` |
| Harness nền (loop, tool registry, sửa lời gọi) | `d6d81b0` |
| Nối `main.py agent`, tool CDB, `conventions.py`, ghi chú khi cắt, P13/0-tệp | `16caf72` |
| Trần token mỗi lượt `agent` + trần thời gian mỗi tool (H1, H2) | `d45c425` |
| Nén quan sát theo cấu trúc, giảm 95% ký tự (H4) | `13a899e` |
| Bộ đánh giá hành vi 11 task, chạy thật 11/11 (H6) | `ca51563` |
| Tham số tuỳ chọn + ép chính sách tool (H3, H5) | `d18d7cb` |
| Lỗi tool có mã, kiểm kết quả, ngân sách prompt, người duyệt (đóng L3) | `3201501` |
| Chạy hàng loạt bằng `--tasks-file` (H9) | `e351653` |
| Lưu trạng thái lượt chạy + `--resume` (H7) | `c9cda51` |
| Nhiều tool trong một bước (H8) | `3829286` |
| Siết harness + eval: chỉ đọc 3 lớp, untrusted observation, grounding, redaction, deadline, `run_id` | `b0d1e19` |
| Cảnh báo số chưa đối chiếu, kiểm `must_filter`, bộ task injection | `3d63c39` |
| Che email/IPv6/MAC, domain tùy chọn, tool `count_events` | `1314049` |

### 7.4. Việc còn lại để thành harness hoàn chỉnh

Các mã H1–H9 đã đóng trong đợt trước (commit ghi ở 7.3). Bảng dưới là việc **còn lại** tính đến 2026-12-08, xếp theo thứ tự nên làm. R1 (chạy lại eval + injection), R3 (deliverable pha Act) và cổng duyệt chặn (R2 cũ, nay qua `--approve`) đã xong trong đợt này.

| Mã | Việc | Vì sao | Nghiệm thu | Công |
|---|---|---|---|---|
| R7 | Kho tri thức giữa các hunt (huntbook, backlog, thư viện detection) | K của PEAK hiện chỉ sống trong một hunt; hunt sau bắt đầu từ zero | `SELECT_TOPIC` đọc backlog, `CREATE_DETECTIONS` ghi vào thư viện, có file `knowledge/*.jsonl` | 1–2 ngày |
| R8 | Adapter Splunk (hiện chỉ SQLite) | "threat hunting" mới ở mức lab | chạy được một hunt trên index thật, cùng giao diện tool | 3–5 ngày |
| R4 | Mở redaction sang free text (`cmdline`, `file_path`, URL) hoặc chế độ `--redact-strict` | nay chỉ che giá trị đã học + IPv4/IPv6/email/MAC; chuỗi tự do vẫn lọt | test: một `cmdline` chứa path nội bộ không học được cũng bị thay token | 1 ngày |
| R5 | Siết grounding: `quote` tối thiểu (ví dụ ≥ 8 ký tự) và kiểm số **có ngữ cảnh** | `quote: "1"` hiện vẫn qua; số chỉ được cảnh báo | test âm: quote quá ngắn bị từ chối; `numbers_unverified` có test riêng | nửa ngày |
| R6 | Chạy live `baseline` và `math` (đã có `hypothesis`) và đo | `peak.py` mới chạy thật một hunt `hypothesis`; chưa có số liệu token/bước cho hai loại còn lại | mỗi loại có một report riêng ghi `run_id`, số bước, token, artifact thiếu | 1 ngày (cần credit API) |

### 7.5. Điều kiện tuyên bố "harness hoàn chỉnh"

Đủ 10 dòng này thì mới gọi là xong. **Trạng thái: 10/10 đạt** (nghiệm thu ghi trong ngoặc):

- [x] Một lệnh trả lời một câu hỏi, có ≥1 lời gọi tool, có `final` ở ≥ 80% lượt chạy. (11/11 mẫu tươi 2026-12-08; hai mẫu khác trong ngày 10/11 — vẫn trên 80%)
- [x] Mỗi lượt có trần token và trần thời gian **thực thi**. (`--token-budget`; `--tool-timeout` chặn từng tool)
- [x] Tool không vượt giới hạn kích thước/thời gian. (nén + cắt 2000 ký tự; timeout là quan sát, không treo vòng)
- [x] Cùng task + cùng cache → cùng transcript, cùng kết luận. (test `test_the_same_task_with_a_warm_cache_gives_the_same_transcript`)
- [x] Trace đủ để trả lời "vì sao chậm / tốn / sai". (`llm.jsonl` + `agent.jsonl`: độ trễ, token, bước, `error_code`)
- [x] Kết luận là **advisory**, người ghi quyết định. (`--reviewer/--decision` → `human_review`)
- [x] Có bộ đánh giá hành vi, số liệu trong báo cáo. (`scripts/eval_agent.py`, mục 4.7)
- [x] Không có hằng số riêng của khách hàng trong `harness/`. (tool nằm ở `tools.py`; `families.yaml` cho phần lập kế hoạch)
- [x] Dữ liệu quan sát là untrusted, tool chỉ đọc ở tầng DB, `final` phải trích dẫn quan sát, có deadline toàn task + `run_id`. (`wrap_observation`, `set_authorizer`, `check_grounding`, `--deadline`, `Harness.run_id`; test tương ứng)
- [x] Agent đi theo **quy trình PEAK**, không chỉ một vòng tự do: 3 pha, 3 hunt type, artifact theo schema, cổng duyệt, dừng/tiếp giữa các bước, và deliverable của pha Act. (`harness/peak.py`, `--peak/--hunt-type/--stop-after/--skip`, `act/`; `test_peak_harness.py`)

### 7.6. Chỉ số riêng cho harness (đọc từ trace và bộ đánh giá)

| Chỉ số | Cách đo | Đích | Hiện tại |
|---|---|---|---|
| Tỉ lệ đúng trên bộ đánh giá | `scripts/eval_agent.py` | ≥ 90% | 100% (11/11, 2026-12-08; 10/11 ở hai mẫu tươi khác trong ngày) |
| Số bước / lượt | `len(result.steps)` | ≤ 6 | 2,18 |
| Tỉ lệ kết thúc bằng `final` | `stopped == "final"` | ≥ 80% | 100% |
| Tỉ lệ phải sửa lời gọi | đếm `YOUR LAST REPLY WAS REJECTED` | ≤ 20% | chưa đo |
| Token / lượt | `llm.total_tokens` | ≤ 20k | 2.524 |
| Hunt PEAK đủ artifact | `PeakResult.complete` | 100% | 1/1 `hypothesis` (15 artifact, 25 lượt, 119.486 token); `baseline`/`math` chưa chạy |
| Tỉ lệ cache hit | `llm.cache_hits / llm.calls` | ≥ 50% khi chạy lại | có (17,8s → 0,0s); eval tắt cache để lấy mẫu độc lập |
| Số lời gọi tool / lượt | trace `kind=tool` | 2–4 | ~2 (baseline) |

## 8. Kế hoạch phát triển

| Pha | Nội dung | Nghiệm thu | Thời lượng |
|---|---|---|---|
| 0 | Hợp nhất `huy`/`tune`, cổng adapter Splunk, dọn results | `pytest` xanh, adapter chạy trong container | 1–1,5 tuần |
| 1 | Chạy thật trên Splunk; đo và cắt token đọc schema | 4/4 kế hoạch chạy hết; `cost_verdict`; token giảm ≥ 40% | 2–3 tuần |
| 2 | Act thật: truyền `live_checker`, CLI `act`, backlog cấp hunt, stakeholder 1 trang, gói IR | 3 `kind` gọi được từ CLI; escalate sinh đủ gói | 0,5–1 tuần |
| 3 | `scope.yaml` + `max_duration` thành đầu vào thật | scope rỗng → "không áp dụng", không sinh 18 truy vấn | 1 tuần |
| 4 | **M-LTH** và hoàn chỉnh harness | 9/9 điều kiện ở 7.5 đã đạt; làm tiếp R1–R6 ở 7.4 (chạy lại eval, cổng duyệt thật, artifact Act) | 1–1,5 tuần |
| 5 | Baseline hunting | lệch cấy vào dữ liệu thử được phát hiện | 1–1,5 tuần |
| 6 | Vòng tri thức: ghi quyết định của người, đo tỉ lệ chấp nhận gợi ý | báo cáo tháng, không cần LLM tổng hợp | 2 tuần |

## 9. Chỉ số theo dõi

| Chỉ số | Hiện tại | Đích |
|---|---|---|
| FP trên tập benign | 0 / 4,38M (CDB) | ≤ 1e-5 trên Splunk thật |
| Recall theo pha | 1 pha | ≥ 3 pha |
| Quy tắc `check` | 20/20 trên 4/4 PoC | giữ 20/20 |
| Truy vấn `grounded` | chưa đo | ≥ 80% truy vấn lõi |
| Token/kế hoạch (`--no-peak`) | 14–17k | ≤ 20k; giảm ≥ 40% khi có manifest |
| Thời gian ra kế hoạch | 50–70s | ≤ 5 phút |
| Kết quả thiếu người duyệt bị chặn | 100% | 100% |
| Hunt có kết luận cuối do người ghi | chưa đo | 100% |

## 10. Sổ rủi ro

| Rủi ro | Mức | Xử lý |
|---|---|---|
| Không có Splunk để thử | Cao | container, hoặc hợp đồng với đội có Splunk từ Pha 1 |
| Lõi quá hẹp, recall thấp | Cao | đo ở Pha 1; nới bằng biến thể tất định, không nới bằng LLM |
| Hợp nhất hai dòng mã thất bại | Trung bình | cổng từng tệp, không merge cây thư mục |
| Prompt injection làm hỏng kế hoạch | Trung bình | giữ nguyên tắc không thực thi đầu ra |
| Cổng duyệt chỉ là hình thức | Cao | chấm mù bởi 2 chuyên gia; đo ở Pha 6 |
| Chi phí LLM khi thêm M-LTH | Trung bình | trần token cứng, cache, lọc ứng viên trước |

## 11. Nhật ký quyết định và câu hỏi mở

Đã chốt: không chạy PoC / không kết nối SIEM; lõi tất định, LLM chỉ gợi ý; PEAK Assistant là tham khảo có nhãn; ba bảo đảm là điều kiện không thương lượng.

Câu hỏi mở:

1. `huy` hay `tune` là dòng chính? (khuyến nghị `huy` + cổng adapter)
2. M-LTH dùng LLM từ xa có được thấy dòng log đã che, hay buộc model cục bộ?
3. Ngưỡng recall tối thiểu để một săn được coi là "đủ tốt"?
4. Có cần ký số kết quả khi đội Execute là bên thứ ba?
5. Thời hạn lưu `backlog/` và dữ liệu kết quả?

## 12. Ảnh cần chụp cho bản in

| Mã | Nội dung | Lấy từ |
|---|---|---|
| H1 | Đầu `plan.md` thật (digest, giả thuyết, việc cho người) | `results/prepare-multi-poc-v04/log4shell/plan.md` |
| H2 | Một bước cổng người trong RUNBOOK | `.../log4shell/RUNBOOK.md` |
| H3 | Dòng kết quả `check` 20/20 | `.../log4shell/check.txt` |
| H4 | Khối S3 trong `core.py` (truy vấn tiến trình cha + `manual_todo`) | `src/hunting/plan/core.py` |
| H5 | Trace một lời gọi LLM (cached + không cached) | `artifacts/traces/llm.jsonl` |
| H6 | Một lượt harness thật (2 tool rồi final) | `artifacts/traces/harness-demo.jsonl` |

Ảnh chụp: cắt thanh công cụ, che đường dẫn tuyệt đối và tên máy thật. Sơ đồ nên dùng mermaid ở trên để tự render.
