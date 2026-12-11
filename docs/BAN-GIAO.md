# Bàn giao — harness cho người làm frontend, Splunk và agent

Tài liệu này nói **ai giữ phần nào, cắm vào đâu, thế nào là xong**. Nó giả định người nhận không đọc hết mã nguồn.

## 1. Nguyên tắc

Harness là **lõi đóng băng**. Ba phần còn lại cắm vào qua interface, không fork, không sửa `harness/loop.py` hay
`harness/peak.py` để "cho vừa". Nếu một thay đổi buộc phải sửa lõi, nó là thay đổi thiết kế và cần bạn review.

```mermaid
flowchart LR
    H["Harness / PeakHarness<br/>harness/loop.py, peak.py"] -->|RowSource| S["Splunk adapter"]
    H -->|approve callback| F["Frontend"]
    H -->|KnowledgeStore| K["knowledge/*.jsonl"]
    H -->|result.json, trace| F
    H -->|LLM callable| L["provider"]
```

## 2. Ai giữ gì

| Phần | Người giữ | Được sửa | Không được sửa |
|---|---|---|---|
| `harness/loop.py`, `harness/peak.py` | bạn | thêm bước/tool theo quy trình dưới | đổi tên `PeakStep`, đổi shape `result.json` |
| `adapters/cdb_adapter.py`, `tools.py` | bạn | — | dev Splunk **không** sửa; họ viết adapter mới |
| `adapters/splunk_adapter.py` (mới) | dev Splunk | toàn bộ file mới | `tools.py`, `RowSource` protocol |
| UI / service | dev frontend | toàn bộ | `result.json` do harness ghi |
| `_PLANS`, `StepSpec`, prompt bước | dev agent | thêm bước, sửa `instruction` | `Harness.run`, `check_grounding` |

## 3. Ba điểm cắm

### 3.1. `RowSource` — cho dev Splunk

`src/hunting/tools.py`:

```python
class RowSource(Protocol):
    def describe_data(self) -> str: ...
    def select_rows(self, where="1=1", limit=50, earliest=None, latest=None) -> list[dict]: ...
    def count_events(self, where="1=1", group_by="", limit=20, earliest=None, latest=None) -> dict: ...
    def identity_values(self, *, include_domains=False) -> dict[str, list[str]]: ...
    def interrupt(self) -> None: ...
```

Chi tiết và bảng map cột: [`ADAPTER-SPLUNK.md`](ADAPTER-SPLUNK.md).

### 3.2. `approve` — cho dev frontend

```python
def approve(spec: StepSpec, artifact: dict) -> Decision   # Decision(decision, artifact, note, reviewer)
```

- `pending` → hunt dừng (`stopped=paused`), artifact vẫn được lưu kèm `_meta.review.decision="pending"`.
- `approved` / `edited` / `rejected` → `--resume` áp quyết định, **không chạy lại bước** (trừ `rejected`).
- CLI đã có sẵn đường file: `--approve decisions.json` với shape `{step: {decision, reviewer, note}}`.
  Frontend có thể sinh đúng file này rồi gọi `main.py agent ... --resume` — **không cần viết callback Python**.

### 3.3. `KnowledgeStore` — dùng chung

`src/hunting/knowledge.py`, 4 file JSONL append-only: `huntbook`, `backlog`, `detections`, `data_dictionary`.
Harness ghi sau hunt `complete`; bước đọc phần liên quan. Frontend chỉ **đọc** để hiển thị.

## 4. Gói bàn giao

| File | Cho ai | Vì sao |
|---|---|---|
| `docs/BAN-GIAO.md` (file này) | cả hai | ownership, DoD |
| `docs/ADAPTER-SPLUNK.md` | dev Splunk | hợp đồng adapter + bẫy |
| `tests/contract/test_row_source.py` | dev Splunk | **bộ test bắt buộc pass** |
| `results/peak-live-2026-12-11/` | frontend | 3 hunt mẫu đầy đủ, làm UI offline không cần LLM |
| `results/agent-eval-2026-12-08/`, `eval/*.jsonl` | cả hai | mẫu hồi quy |
| `docs/HUONG-DAN-SU-DUNG.md` | cả hai | cờ CLI, mã thoát |
| `.env.example` | cả hai | mẫu cấu hình (không giao `.env`) |

**Không giao:** `.env` (khoá thật), `data/*.sqlite` (856 MB, dựng lại bằng `scripts/ingest_botsv1_eval.py`),
`artifacts/` (output, gitignored).

## 5. Đóng băng trước khi bàn giao

Đây là những thứ người khác sẽ dựa vào; đổi phải báo trước.

**`result.json`** (harness ghi, frontend đọc):

```text
run_id, hunt_type, stopped, complete, turns, skipped, failed,
artifacts{ <step>: { ...field nghiệp vụ, "_meta": {phase, gated, review{required,decision,reviewer,note}} } },
reviews{ <step>: review }, errors{ <step>: [problem] }, deliverables{...},
llm{calls, tokens, model, cache_hits, meter}, human_review{advisory, reviewer, decision, note, at}
```

**`peak_state.json`** (resume): `hunt_type, run_id, cursor, stopped, skipped, failed, turns, artifacts, reviews, errors`.

**Mã thoát** `main.py agent`: `0` complete/final · `6` paused, incomplete, hết bước/ngân sách/hạn · `2` input ·
`3` LLM · `4` không có bước hợp lệ.

**Trace** (`artifacts/traces/agent.jsonl`): mỗi dòng có `run_id` dạng `<hunt_id>-<step>`, `kind`
(`tool|step|final|budget|llm_error`), `tool`, `latency_ms`, `error_code`. Gom theo tiền tố `run_id` là ra một hunt.

**Tên bước** (`PeakStep`): frontend hiển thị theo đúng tên này. Thêm bước mới thì được; đổi tên thì không.

**Quy ước artifact:** field ngoài `_meta` là dữ liệu nghiệp vụ; `_meta` là của harness, frontend không ghi vào.

## 6. Definition of Done

**Harness (bạn)**
- `pytest -q` xanh, `ruff check src tests scripts` sạch.
- 3 hunt type chạy live có số liệu trong `results/`.
- Không còn TODO P0/P1 trong `docs/BAO-CAO-TONG-HOP.md` mục 7.4.

**Dev Splunk**
- `SplunkAdapter` pass `pytest tests/contract -q` (thêm nhánh vào `targets()`).
- `describe_data` đúng format (có dòng `Columns:` + bảng markdown).
- Chạy `main.py agent --peak --hunt-type hypothesis ... --db` trỏ adapter mới, `complete=True` trên index thật.
- Không có lệnh ghi nào lọt ra Splunk (kiểm bằng role chỉ đọc + test).

**Dev frontend**
- Đọc được `result.json` + `peak_state.json` của cả 3 hunt mẫu.
- Hiển thị bước theo `_meta.phase`, đánh dấu bước `review.required`.
- Sinh `decisions.json`, gọi `--resume`, thấy hunt chạy tiếp đúng bước.
- Hiển thị `act/hunt_document.md`, `detections.json`, `backlog.json`, `gaps.json`, `escalation.json`.
- Không hiển thị `_meta` như dữ liệu nghiệp vụ.

**Dev agent**
- Thêm một bước mới = thêm `PeakStep` + `StepSpec` + test; không sửa `Harness.run`.
- Thêm một tool = thêm `Tool` trong `tools.py` + test; tool phải khai `read_only` và `cancel` nếu chạy lâu.

## 7. Quy trình thêm một bước PEAK

1. Thêm tên vào `PeakStep` (`harness/peak.py`).
2. Thêm `StepSpec` vào `_PLANS` (hoặc hàm dùng chung như `_scope()`, `_analyze()`).
3. Khai `fields` + validator; field dài (markdown) đặt `text_field`; field tuỳ chọn đặt `optional_fields`.
4. Nếu bước cần người duyệt: `gated=True`.
5. Thêm test trong `tests/unit/test_peak_harness.py` (đi hết chuỗi + artifact hợp lệ).
6. Cập nhật `docs/LUONG-HOAT-DONG.md` mục 4.1 và `README.md` nếu có cờ mới.

## 8. Bẫy đã biết (đừng dẫm lại)

- `describe_data` là **prompt**, không phải log: đổi format là đổi hành vi model.
- `select_rows` so sánh `timestamp` **dạng chuỗi ISO**; Splunk dùng epoch — adapter tự dịch, đừng đổi kiểu ở tầng tool.
- Model hay **echo lại observation** sau JSON và trả **markdown thô** ở bước tài liệu; parser đã chịu được, đừng "sửa" nó thành strict.
- `_artifact_text` cắt theo ký tự: artifact dài (plan nhiều query) có thể bị cắt giữa JSON — nếu thấy model than "JSON hỏng", kiểm chỗ này trước.
- Bước không có tool thì **không** được yêu cầu `evidence`; bước có tool thì bắt buộc.
- `--resume` chỉ chạy lại bước nằm trong `failed`; bước đã có artifact thì giữ nguyên.
- Deadline kiểm **giữa các bước**, không cắt ngang một lời gọi LLM.

## 9. Lệnh chạy nhanh

```bash
python -m pytest -q                      # 389 test
python -m pytest tests/contract -q       # 14 test hợp đồng adapter
python main.py agent --peak --hunt-type hypothesis --task "..." --max-steps 4 --deadline 900
python main.py agent --peak --task "..." --approve decisions.json --resume
python scripts/eval_agent.py --peak --hunt-type hypothesis --limit 3
```

## 10. Thứ tự bàn giao

1. Bạn: chốt tài liệu + contract test (đã có trong repo).
2. Dev Splunk và dev frontend làm **song song**: frontend dùng `results/`, Splunk dùng contract test.
3. Bạn review PR adapter theo contract test; review PR frontend theo mục 5.
4. Chốt: một hunt thật trên Splunk + một buổi demo UI.
