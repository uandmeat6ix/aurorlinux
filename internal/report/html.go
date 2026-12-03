package report

import (
	"html/template"
	"os"
	"strings"

	"aurorlinux/internal/i18n"
)

var htmlFuncs = template.FuncMap{
	"t":      func(k string, a ...any) string { return i18n.T(k, a...) },
	"join":   strings.Join,
	"upper":  strings.ToUpper,
	"sevs":   func() []string { return []string{"critical", "high", "medium", "low"} },
	"starts": StartsLabel,
	"node":   NodeLabel,
	"hop":    hopText,
	"steps":  StepsLabel,
	"lower":  strings.ToLower,
	"fw": func(k string) string {
		if n := FrameworkNames[k]; n != "" {
			return n
		}
		return k
	},
	"str": func(v any) string { return strings.TrimSpace(toString(v)) }, // auto-escaped by html/template
}

func toString(v any) string {
	if s, ok := v.(interface{ String() string }); ok {
		return s.String()
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// WriteHTML renders a self-contained interactive HTML report.
func WriteHTML(r *Report, path string) error {
	tpl, err := template.New("r").Funcs(htmlFuncs).Parse(htmlTpl)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return tpl.Execute(f, r)
}

const htmlTpl = `<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AurorLinux · {{.Host.Hostname}}</title>
<style>
:root{--bg:#f7f8fa;--card:#fff;--fg:#1b1f24;--mut:#5d6672;--line:#e3e6ea;--crit:#a3127a;--high:#cf2e2e;--med:#c27c00;--low:#2f6fd6;--ok:#1d8a4a;--skip:#8a919b;--acc:#0e7c86}
@media (prefers-color-scheme:dark){:root{--bg:#0f1216;--card:#171b21;--fg:#e6e9ee;--mut:#9aa3ae;--line:#272d36;--crit:#e563c2;--high:#ff6b6b;--med:#f2b33d;--low:#6aa5ff;--ok:#4cc982;--skip:#7b838e;--acc:#3cc5cf}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px 60px;overflow-wrap:anywhere}
.tw{overflow-x:auto;border-radius:10px}
h1{font-size:22px;margin:0}h1 span{color:var(--acc)}h2{font-size:16px;margin:32px 0 12px}
.sub{color:var(--mut);margin:4px 0 20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.big{font-size:30px;font-weight:700;line-height:1.1}.lbl{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.sev{display:inline-block;min-width:70px;font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:99px;color:#fff;text-align:center}
.s-critical{background:var(--crit)}.s-high{background:var(--high)}.s-medium{background:var(--med)}.s-low{background:var(--low)}.s-info{background:var(--skip)}
.st{font-weight:700;font-size:12px}.st-PASS{color:var(--ok)}.st-FAIL{color:var(--high)}.st-SKIP{color:var(--skip)}.st-ERROR{color:var(--crit)}
.tag{font-size:11px;font-weight:700;border:1px solid currentColor;border-radius:4px;padding:0 5px;margin-left:4px}
.t-p{color:var(--high)}.t-l{color:var(--med)}.t-s{color:var(--crit)}
.bar{height:8px;border-radius:99px;background:var(--line);overflow:hidden;margin-top:8px}.bar i{display:block;height:100%;background:var(--acc)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.filters input,.filters select{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.filters input{flex:1;min-width:180px}
details.f{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-bottom:8px}
details.f summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style:none}
details.f summary::-webkit-details-marker{display:none}
.fid{font-family:ui-monospace,Menlo,monospace;font-weight:700;min-width:70px}
.body{padding:0 14px 14px 14px;border-top:1px solid var(--line)}
.body p{margin:10px 0}.k{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
code,pre{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
pre{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-all}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--mut);text-transform:uppercase}
.ap{border-left:4px solid var(--high)}
.mut{color:var(--mut)}
.fix{border:1px solid var(--line);border-left:4px solid var(--ok);border-radius:8px;padding:2px 12px;margin-top:10px}
.refs{margin:4px 0 10px;padding-left:22px}.refs li{margin:3px 0}.refs .mut{font-size:12px}
.chain{margin:6px 0;padding-left:18px;font-family:ui-monospace,Menlo,monospace;font-size:12.5px}.chain li{margin:2px 0;list-style:"⤷ "}
.gp{margin-bottom:10px;border-left:4px solid var(--high)}.gp.poss{border-left-color:var(--med)}
.hops{list-style:none;padding-left:6px;margin:10px 0 0}.hops li{position:relative;padding:2px 0 2px 18px}
.hops li.start{padding-left:0;font-weight:700}.hops li:before{content:"└─▶";position:absolute;left:-2px;color:var(--high)}
.hops li.start:before{content:""}.hops li.mem:before{content:"└─";color:var(--mut)}.hops li.pos:before{color:var(--med)}
.hops .node{font-weight:700;margin-top:2px}.hops .ev{font-size:12px;font-family:ui-monospace,Menlo,monospace}
.refs a{color:var(--acc)}.r-mitre a,.r-nist80053 a,.r-nistcsf a{color:var(--mut)}
</style></head><body><div class="wrap">
<h1><span>Auror</span>Linux <small class="mut">{{.Version}}</small></h1>
<div class="sub">{{t "subtitle"}}<br>{{t "host"}}: <b>{{.Host.Hostname}}</b> · {{.Host.OS}} ({{.Host.Platform}}/{{.Host.Arch}}) · {{t "kernel"}} {{.Host.Kernel}} · {{t "user"}}: {{if .Host.IsRoot}}{{t "root"}}{{else}}{{t "nonroot"}}{{end}} · {{t "generated"}} {{.Started.Format "2006-01-02 15:04"}}<br>{{t "lens"}}: <b>{{.Host.Lens}}</b>{{if .Host.Container}} · {{t "container"}}: <b>{{.Host.Container}}</b>{{end}}</div>

<div class="grid">
 <div class="card"><div class="lbl">{{t "score"}}</div><div class="big">{{.Score}}<small class="mut">/100</small> · {{.Grade}}</div><div class="bar"><i style="width:{{.Score}}%"></i></div>{{with .CapNote}}<div class="mut">{{.}}</div>{{end}}</div>
 <div class="card"><div class="lbl">{{t "FAIL"}}</div><div class="big st-FAIL">{{.Summary.Fail}}</div><div class="mut">{{$fb := .Summary.FailBySeverity}}{{range sevs}}{{$n := index $fb .}}{{if $n}}{{t .}} {{$n}} &nbsp;{{end}}{{end}}</div></div>
 <div class="card"><div class="lbl">{{t "PASS"}}</div><div class="big st-PASS">{{.Summary.Pass}}</div></div>
 <div class="card"><div class="lbl">{{t "SKIP"}} / {{t "ERROR"}}</div><div class="big st-SKIP">{{.Summary.Skip}} / {{.Summary.Error}}</div></div>
</div>

<h2>{{t "attack_paths"}}</h2>
{{if .AttackPaths}}<table class="ap">{{range .AttackPaths}}<tr><td style="width:90px"><span class="sev s-{{.Severity}}">{{t .Severity}}</span></td><td><b class="fid">{{.ID}}</b> {{.Title}}
{{if .Offensive.Privesc}}<span class="tag t-p">{{t "privesc"}}</span>{{end}}{{if .Offensive.Lateral}}<span class="tag t-l">{{t "lateral"}}</span>{{end}}{{if .Offensive.Persistence}}<span class="tag t-s">{{t "persistence"}}</span>{{end}}
{{if .Evidence}}<ul class="chain">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul>{{end}}
<div class="mut">{{str .Offensive.Note}} {{if .Offensive.Mitre}}<code>{{join .Offensive.Mitre ", "}}</code>{{end}}</div></td></tr>{{end}}</table>
{{else}}<div class="card st-PASS">{{t "attack_none"}}</div>{{end}}

{{if .Graph}}<h2>{{t "sec_graph"}}</h2>
{{range .Graph}}<div class="card gp{{if .Possible}} poss{{end}}"><b>{{t "ly_graph_line" (starts .Starts) (node .Target) (steps .Steps)}}</b>
<span class="tag {{if .Possible}}t-l{{else}}t-p{{end}}">{{if .Possible}}{{t "st_check"}}{{else}}{{t "st_exposed"}}{{end}}</span>
<ol class="hops"><li class="start">{{starts .Starts}}</li>{{range .Hops}}<li class="{{if .Membership}}mem{{else if .Possible}}pos{{end}}"><span class="via">{{hop .}}</span>{{if .Check}} <code>{{.Check}}</code>{{end}}{{if .Evidence}}<div class="mut ev">{{.Evidence}}</div>{{end}}<div class="node">{{node .To}}</div></li>{{end}}</ol></div>{{end}}
{{end}}
{{if .Drift}}<h2>{{t "drift"}}</h2><div class="card">
{{if .Drift.NewFails}}<div><b class="st-FAIL">{{t "drift_new"}}:</b> {{join .Drift.NewFails ", "}}</div>{{end}}
{{if .Drift.Fixed}}<div><b class="st-PASS">{{t "drift_fixed"}}:</b> {{join .Drift.Fixed ", "}}</div>{{end}}
{{if and (not .Drift.NewFails) (not .Drift.Fixed)}}{{t "drift_none"}}{{end}}</div>{{end}}

<h2>{{t "findings"}}</h2>
<div class="filters">
 <input id="q" placeholder="{{t "search"}}">
 <select id="fs"><option value="">{{t "status"}}: {{t "all"}}</option><option value="FAIL">{{t "FAIL"}}</option><option value="PASS">{{t "PASS"}}</option><option value="SKIP">{{t "SKIP"}}</option><option value="ERROR">{{t "ERROR"}}</option></select>
 <select id="fv"><option value="">{{t "severity"}}: {{t "all"}}</option><option value="critical">{{t "critical"}}</option><option value="high">{{t "high"}}</option><option value="medium">{{t "medium"}}</option><option value="low">{{t "low"}}</option></select>
</div>
<div id="list">
{{range .Findings}}<details class="f" data-s="{{.Status}}" data-v="{{.Severity}}" data-t="{{lower .ID}} {{lower .Title}} {{lower .Category}}">
<summary><span class="st st-{{.Status}}" style="min-width:60px">{{t (print .Status)}}</span><span class="sev s-{{.Severity}}">{{t .Severity}}</span><span class="fid">{{.ID}}</span><span>{{.Title}}</span>
{{if .Offensive.Privesc}}<span class="tag t-p">{{t "privesc"}}</span>{{end}}{{if .Offensive.Lateral}}<span class="tag t-l">{{t "lateral"}}</span>{{end}}{{if .Offensive.Persistence}}<span class="tag t-s">{{t "persistence"}}</span>{{end}}</summary>
<div class="body">
{{if .Description}}<p>{{.Description}}</p>{{end}}
{{if .Reason}}<p><span class="k">{{t "reason"}}</span><br>{{.Reason}}</p>{{end}}
{{if .Evidence}}<p><span class="k">{{t "evidence"}}</span></p><pre>{{join .Evidence "\n"}}</pre>{{end}}
{{if .Offensive.Mitre}}<p><span class="k">MITRE ATT&amp;CK</span><br>{{range .Offensive.Mitre}}<code>{{.}}</code> {{end}} <span class="mut">{{str .Offensive.Note}}</span></p>{{end}}
{{if .Compliance}}<p><span class="k">{{t "compliance"}}</span><br>{{range $fw,$c := .Compliance}}<b>{{fw $fw}}</b>: {{join $c ", "}}<br>{{end}}</p>{{end}}
<div class="fix">
{{if .Remediation}}<p><span class="k">{{t "fix"}}</span><br>{{.Remediation}}</p>{{end}}
{{if .Script}}<p><span class="k">{{t "script_s"}}</span></p><pre>{{.Script}}</pre>{{end}}
{{if .References}}<p><span class="k">{{t "references"}}</span></p><ol class="refs">{{range .References}}<li class="r-{{.Kind}}"><a href="{{.URL}}" rel="noopener noreferrer" target="_blank">{{.Label}}</a> <span class="mut">{{.URL}}</span></li>{{end}}</ol>{{end}}
</div>
</div></details>{{end}}
</div>

{{if .Compliance}}<h2>{{t "compliance"}}</h2>
<div class="tw"><table><tr><th>{{t "framework"}}</th><th>{{t "control"}}</th><th>{{t "FAIL"}}</th><th>{{t "checks"}}</th></tr>
{{range .Compliance}}<tr><td>{{fw .Framework}}</td><td><code>{{.Control}}</code></td><td class="st-FAIL"><b>{{len .Failing}}</b></td><td>{{join .Failing ", "}}</td></tr>{{end}}</table></div>{{end}}
</div>
<script>
(function(){var q=document.getElementById('q'),fs=document.getElementById('fs'),fv=document.getElementById('fv');
var items=[].slice.call(document.querySelectorAll('details.f'));
function apply(){var t=q.value.toLowerCase(),s=fs.value,v=fv.value;items.forEach(function(e){
var ok=(!s||e.dataset.s===s)&&(!v||e.dataset.v===v)&&(!t||e.dataset.t.indexOf(t)>=0);e.style.display=ok?'':'none';});}
q.oninput=fs.onchange=fv.onchange=apply;})();
</script></body></html>`
