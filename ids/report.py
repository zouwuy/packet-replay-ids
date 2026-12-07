"""Self-contained HTML; no CDN, remote scripts, or payload rendering."""
from html import escape
import json


def render(summary, alerts, preview):
    esc = lambda value: escape(str(value), quote=True)
    from .engine import Detector
    names = Detector.NAMES
    maximum = max(summary['protocol_counts'].values(), default=1)
    bars = ''.join(f'<div class="barrow"><b>{esc(k)}</b><div class="bar" style="width:{v/maximum*70:.2f}%"></div><span>{v}</span></div>'
                   for k,v in summary['protocol_counts'].items())
    rows = ''.join('<tr data-rule="'+esc(a['rule'])+'">'+''.join('<td>'+esc(v)+'</td>' for v in
                   (a['id'], a['name'], a['src'], a['dst'], f"{a['timestamp']:.6f}",
                    a['packet_number'], a['reason'], ', '.join(map(str,a['ports'])), ', '.join(a.get('targets',[]))))+'</tr>' for a in alerts)
    packets = ''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in
                     (p['number'], f"{p['timestamp']:.6f}",p['protocol'], p['src'],p['sport'],p['dst'],p['dport']))+'</tr>' for p in preview)
    choices = ''.join(f'<option value="{k}">{v}</option>' for k,v in names.items())
    coverage = esc(summary.get('coverage_message','检测结论只覆盖已解析数据和已配置规则。'))
    skipped = esc(summary.get('skipped_record_count',0))
    labels = {'unsupported_network':'不支持的网络协议或链路封装',
              'unsupported_transport':'不支持的传输协议','malformed':'畸形报文',
              'truncated_ipv4':'IPv4报文截断','fragmented_ipv4':'未重组的IPv4分片','fragmented_ipv6':'IPv6分片',
              'late_timestamp':'超出重排范围的迟到包','buffered_unprocessed':'停止时缓冲中未处理的包',
              'missing_timestamp':'PCAPNG无时间戳包','unsupported_linktype':'不支持的链路类型',
              'truncated_ipv6':'IPv6报文截断','unsupported_ipv6_jumbogram':'IPv6超大报文'}
    reason_rows = ''.join(f'<tr><td>{esc(labels.get(k,k))}</td><td>{esc(v)}</td></tr>'
                          for k,v in summary.get('skipped_reasons',{}).items())
    reasons = ('<table><thead><tr><th>跳过原因</th><th>记录数</th></tr></thead><tbody>'+
               reason_rows+'</tbody></table>') if reason_rows else '<p>无跳过记录。</p>'
    no_alerts = '<p>本次没有产生规则告警，请结合解析覆盖情况判断。</p>' if not alerts else ''
    return '''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>网络入侵检测分析报告</title><style>
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#172c43;font:15px/1.6 system-ui,"Microsoft YaHei",sans-serif}
header{padding:30px max(24px,5vw);background:#123650;color:white}h1{margin:0;font-size:28px}header p{margin:8px 0 0;color:#cbdce7}
main{max-width:1400px;margin:auto;padding:24px}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
.card,section{background:white;padding:22px;border:1px solid #dce5ee;border-radius:10px;margin-bottom:20px}.card strong{display:block;font-size:30px;color:#126b79}
h2{font-size:19px;margin:0 0 16px}.notice{border-left:4px solid #db9e32;padding:12px;background:#fff7e5}.barrow{display:flex;align-items:center;gap:16px;margin:12px 0}.barrow b{width:55px}.bar{height:18px;background:#168291;border-radius:3px}
.scroll{overflow:auto;max-height:520px}table{border-collapse:collapse;width:100%;font-size:13px}td,th{padding:10px;text-align:left;border-bottom:1px solid #e0e8ee;white-space:nowrap}th{background:#edf3f7;position:sticky;top:0}tr:nth-child(even){background:#f7fafc}
input,select{padding:9px;border:1px solid #b9cbd8;border-radius:5px;margin:0 8px 12px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}small{color:#567}
@media(max-width:650px){.cards{grid-template-columns:repeat(2,1fr)}main{padding:12px}h1{font-size:23px}}
</style><header><h1>网络入侵检测系统</h1><p>PCAP / PCAPNG · IPv4 / IPv6 · 可解释滑动窗口规则</p></header><main>'''+f'''
<div class="cards"><div class="card">PCAP 记录<strong>{summary['capture'].get('records',0)}</strong></div>
<div class="card">成功解析<strong>{summary['capture'].get('parsed',0)}</strong></div>
<div class="card">规则告警<strong>{len(alerts)}</strong></div>
<div class="card">解析检测与 CSV 导出<strong>{summary['processing_seconds']:.4f}s</strong></div></div>
<p class="notice">规则告警表示流量符合阈值特征，需要进一步核查。无告警不能证明流量安全。支持离线、定时回放和实时采集；不自动封禁，不分析加密载荷。IPv4/IPv6分片与TCP流重组不在本版范围；跳过记录会单独说明。</p>
<section id="coverage"><h2>解析覆盖情况</h2><p>版本 {esc(summary.get('software_version',''))} · 模式 {esc(summary.get('run_mode','offline'))} · 已处理 {esc(summary.get('processed_packets',summary['capture'].get('parsed',0)))} · 忽略SYN重传 {esc(summary.get('syn_retransmits_ignored',0))}</p><p class="notice">{coverage}</p><p>跳过记录：{skipped}</p>{reasons}</section>
<section><h2>协议分布</h2>{bars or '没有可解析数据包'}</section>
<section><h2>告警明细</h2>{no_alerts}<select id="rule"><option value="">全部规则</option>{choices}</select><input id="query" placeholder="筛选源地址或目标地址" aria-label="筛选源地址或目标地址">
<div class="scroll"><table id="alerts"><thead><tr><th>编号</th><th>规则</th><th>源地址</th><th>目标地址</th><th>时间戳</th><th>触发包</th><th>依据</th><th>目的端口集合</th><th>目标集合</th></tr></thead><tbody>{rows}</tbody></table></div>
<small>表中时间为 PCAP 的 Unix 时间戳；同规则同源目标在冷却时间内合并告警。</small></section>
<section><h2>数据包预览</h2><small>最多显示前200个解析包，完整记录见packets.csv；实时告警另见alerts_live.jsonl。</small><div class="scroll"><table><thead><tr><th>编号</th><th>时间戳</th><th>协议</th><th>源地址</th><th>源端口</th><th>目标地址</th><th>目标端口</th></tr></thead><tbody>{packets}</tbody></table></div></section>
<section><h2>分析配置与覆盖情况</h2><pre>{esc(json.dumps(summary,ensure_ascii=False,indent=2))}</pre></section>
<script>function filterRows(){{let r=document.getElementById('rule').value,q=document.getElementById('query').value.trim();document.querySelectorAll('#alerts tbody tr').forEach(x=>{{x.hidden=(r&&x.dataset.rule!==r)||(q&&!x.cells[2].textContent.includes(q)&&!x.cells[3].textContent.includes(q)&&!x.cells[8].textContent.includes(q));}})}}document.getElementById('rule').addEventListener('change',filterRows);document.getElementById('query').addEventListener('input',filterRows);</script></main></html>'''
