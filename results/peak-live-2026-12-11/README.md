# PEAK live runs — 2026-12-11

| Hunt | run_id | stopped | complete | turns | calls | tokens | artifacts | deliverables |
|---|---|---|---|---|---|---|---|---|
| baseline | `75a92acbbd2b` | complete | True | 34 | 35 | 195,770 | 16 | hunt_document, detections, backlog, gaps, escalation |
| math | `f89133ae2809` | complete | True | 38 | 39 | 212,666 | 18 | hunt_document, detections, backlog, gaps, escalation |

Reproduce:

```bash
python main.py agent --peak --hunt-type baseline --task "..." --max-steps 4 --deadline 1200
python main.py agent --peak --hunt-type math --task "..." --max-steps 4 --deadline 1200
```
