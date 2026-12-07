# Packet Replay IDS · 网络入侵检测与回放验证

[![Offline tests](https://github.com/zouwuy/packet-replay-ids/actions/workflows/tests.yml/badge.svg)](https://github.com/zouwuy/packet-replay-ids/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-106-success)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-blue)

同一份流量，实时分析和事后回放能否得到相同的告警？这个 Python 项目让两种模式共用解析器和检测规则，并把每条告警关联到触发它的报文编号，方便逐条复核。

**347 条合成报文 · 6 条告警 · 106 项测试通过**　｜　[查看告警明细](docs/example-alerts.csv) · [下载后打开交互报告](docs/example-report.html)

## 跑一次离线分析

使用 Python 3.11 或 3.12，在仓库根目录执行。离线分析和测试只依赖标准库，无需网卡权限。

```bash
python app.py analyze data/mixed.pcap -o output/demo
python tools/verify.py
python tools/evaluate.py
```

在浏览器打开 `output/demo/report.html`，按规则或地址筛选告警。Windows 安装 Python 3.11 和 py 启动器后，也可以双击 `run_demo.bat`。桌面界面用 `python gui.py` 启动，需要 Tk。实时采集另需 Wireshark 的 dumpcap 和对应系统的抓包权限，Windows 需要 Npcap。请只分析获授权的流量。

## 如何复核一次误报

1. 在 [告警表](docs/example-alerts.csv) 里搜索 `ICMP_RATE`，找到两条不同来源的记录。
2. 对照 [场景标签](data/labels.json)，其中一条来自正常的高频网络诊断。报文频率达到了告警阈值，但规则无法仅凭报文头和频率判断业务意图。
3. 使用 `python tools/validate_samples.py` 检查 13 组规则行为。已知误报对照通过，表示这个现象仍可复现。

按文件评估时，11 个带标签合成场景中，5 个异常场景均告警，6 个正常场景中 1 个误报。按“出现任意告警即判为异常”计算，精确率 83.33%，召回率 100%。样本很小，不能据此估计生产网络的检测效果。混合文件的 347 条报文是另一种统计口径。

## 代码从哪里读

| 关注点 | 实现 |
|---|---|
| PCAP / PCAPNG 解码、IPv4 / IPv6、截断记录 | [pcap.py](ids/pcap.py) |
| 滑动窗口、重传处理、告警合并 | [engine.py](ids/engine.py) · [规则配置](config/default.json) |
| 离线回放与实时采集 | [service.py](ids/service.py) · [live.py](ids/live.py) |
| 合成样本与回归测试 | [样本生成](tools/make_samples.py) · [测试目录](tests/) |

本项目由个人课程实践整理。仓库只附合成样本。测试计数来自 Linux / Python 3.12 的本地复测，未在该环境验证 Windows 网卡采集。新产生的抓包、运行日志和报告默认不提交。
