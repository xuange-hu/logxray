# logxray

log redaction forensics。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd logxray
python -m pip install -e .
python -m logxray --log config/example.log
python -m logxray --log config/example.log --policy config/policy.json --format json
python -m logxray --log config/example.log --fail-on critical
```

## 设计要点

- Full exposure and weak masking are separate findings with separate severities.
- Token exposure is critical; phone and email are graded independently.
- Pattern sets are replaceable through a JSON policy file.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
