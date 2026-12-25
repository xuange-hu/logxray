# logxray


[![ci](https://github.com/xuange-hu/logxray/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/logxray/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/logxray/releases/tag/v1)

log redaction forensics。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd logxray
python -m pip install "logxray @ git+https://github.com/xuange-hu/logxray@v1"
python -m logxray --log config/example.log
python -m logxray --log config/example.log --policy config/policy.json --format json
python -m logxray --log config/example.log --fail-on critical
```

第一条命令输出：

```text
logxray report
  lines       : 3
  exposures   : 3
  findings    : 4
  [critical] LX003 example.log:2 credential in log
             evidence: token=tok_abcdefghijklmnop | DEBUG auth token=tok_abcdefghijklmnop
  [high    ] LX001 example.log:1 unmasked phone number
             evidence: phone=13812345678 | INFO login user=13812345678 email=a@example.com
  [medium  ] LX002 example.log:1 unmasked email
             evidence: email=a@example.com | INFO login user=13812345678 email=a@example.com
  [info    ] LX005 example.log:3 PII keyword without match
             evidence: INFO profile phone=138****5678
  note: pattern matching is format-specific; extend patterns for your own log schema
```

## 设计要点

- Full exposure and weak masking are separate findings with separate severities.
- Token exposure is critical; phone and email are graded independently.
- Pattern sets are replaceable through a JSON policy file.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
