"""处理页：审批人在浏览器里打开邮件（或 IM）里的链接看到的页面。

只有一份纯 HTML 和一份样式表，没有任何脚本（CSP 里也没有 script-src），所以不存在跨站脚本的面。
页面上所有文字都来自核心登记的通知，输出前一律转义；文件内容从来不会到这里。
"""
from __future__ import annotations

import html
from typing import Dict, List

STYLE = """
:root { color-scheme: light dark; --bg:#f6f7f9; --card:#ffffff; --text:#1f2329; --muted:#646a73; --line:#dee0e3;
        --ok:#2ea121; --danger:#d83931; --focus:#3370ff; }
@media (prefers-color-scheme: dark) { :root { --bg:#141414; --card:#1f1f1f; --text:#f0f0f0; --muted:#bbbdc2; --line:#3a3a3a; } }
* { box-sizing: border-box }
body { margin:0; padding:32px 16px; background:var(--bg); color:var(--text); font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif }
main { max-width:640px; margin:0 auto; background:var(--card); border:1px solid var(--line); border-radius:12px; padding:28px 28px 24px }
h1 { font-size:18px; margin:0 0 4px; line-height:1.4 }
p.lead { margin:0 0 18px; color:var(--muted); font-size:13px }
dl { margin:0 0 20px; padding:0 }
dl div { display:grid; grid-template-columns:6.2em 1fr; gap:12px; padding:8px 0; border-top:1px solid var(--line) }
dl div:first-child { border-top:0 }
dt { color:var(--muted); font-weight:600; word-break:keep-all }
dd { margin:0; white-space:pre-wrap; overflow-wrap:anywhere }
label { display:block; font-weight:600; margin:0 0 6px }
textarea { width:100%; min-height:96px; padding:10px 12px; border:1px solid var(--line); border-radius:8px; font:inherit;
           color:var(--text); background:var(--card); resize:vertical }
textarea:focus { outline:2px solid var(--focus); outline-offset:1px }
.actions { display:flex; gap:12px; margin-top:18px }
button { flex:1; min-height:46px; border:0; border-radius:8px; font:inherit; font-weight:700; cursor:pointer }
button.approve { background:var(--ok); color:#fff }
button.reject { background:var(--danger); color:#fff }
button:focus-visible { outline:3px solid var(--focus); outline-offset:2px }
.result { border-radius:10px; padding:18px 20px; margin:0 0 18px; font-weight:700 }
.result.done, .result.pending { background:rgba(46,161,33,.12) }
.result.failed, .result.refused, .result.invalid { background:rgba(216,57,49,.12) }
small.foot { display:block; margin-top:20px; color:var(--muted); font-size:12px }
"""

TITLE = "SFSS 外发审批"


def _page(body: str) -> bytes:
    return (f"<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<meta name=\"robots\" content=\"noindex,nofollow\">"
            f"<title>{html.escape(TITLE)}</title>"
            f"<link rel=\"stylesheet\" href=\"/static/approval.css\"></head><body><main>{body}</main></body></html>").encode("utf-8")


def _facts(lines: List[str]) -> str:
    rows = []
    for line in lines:
        label, separator, value = line.partition("：")
        if separator:
            rows.append(f"<div><dt>{html.escape(label)}</dt><dd>{html.escape(value)}</dd></div>")
        else:
            rows.append(f"<div><dt></dt><dd>{html.escape(line)}</dd></div>")
    return "<dl>" + "".join(rows) + "</dl>"


def decision_page(notice: Dict) -> bytes:
    """待处理的通知：事实清单、意见框、批准与驳回两个按钮。表单是普通的 POST，不依赖脚本。"""
    body = (f"<h1>{html.escape(notice['title'])}</h1>"
            f"<p class=\"lead\">请在下面批准或驳回。这个链接只发给收到通知的审批人，处理一次后即失效。</p>"
            + _facts(notice["lines"]) +
            "<form method=\"post\" action=\"/a/" + html.escape(notice["token"], quote=True) + "\">"
            "<label for=\"comment\">审批意见（批准时可不填；驳回时必填）</label>"
            "<textarea id=\"comment\" name=\"comment\" maxlength=\"1000\" rows=\"4\"></textarea>"
            "<div class=\"actions\">"
            "<button class=\"approve\" type=\"submit\" name=\"decision\" value=\"approved\">批准</button>"
            "<button class=\"reject\" type=\"submit\" name=\"decision\" value=\"rejected\">驳回</button>"
            "</div></form>"
            "<small class=\"foot\">页面上显示的是文件的类型与结构，不是文件本身；文件不会离开隔离区。</small>")
    return _page(body)


def result_page(state: str, message: str) -> bytes:
    return _page(f"<h1>{html.escape(TITLE)}</h1><div class=\"result {html.escape(state, quote=True)}\">{html.escape(message)}</div>"
                 "<small class=\"foot\">可以关闭这个页面。</small>")
