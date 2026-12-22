using System.Net;
using System.Text;

namespace Aade.Authorization.Testing;

internal static class HtmlReport
{
    private static string E(string text) => WebUtility.HtmlEncode(text);
    private static void AppendDescription(StringBuilder html, AuthorizationPair? value)
    {
        if (value is null) { html.Append('—'); return; }
        var route = E(value.RouteTemplate);
        // Quote templates containing spaces so the boundaries are visible in a diff.
        if (value.RouteTemplate.Contains(' ')) route = $"&quot;{route}&quot;";
        html.Append($"{E(value.Method)} {route} &#183; {value.AllowedStatus} / {value.DeniedStatus} &#183; {E(value.Expectation)}");
        if (value.RequireSamePath) html.Append(" &#183; same path required");
        if (value.VerifyWrite) html.Append(" &#183; write check required");
    }

    public static string Render(AuthorizationReport report)
    {
        var html = new StringBuilder();
        Render(report, html, null);
        return html.ToString();
    }

    public static void Write(AuthorizationReport report, TextWriter writer) =>
        Render(report, new StringBuilder(8192), writer);

    private static void Render(AuthorizationReport report, StringBuilder html, TextWriter? writer)
    {
        void FlushBatch()
        {
            if (writer is null || html.Length < 8192) return;
            writer.Write(html);
            html.Clear();
        }

        var status = report.Passed ? "Passed" : "Review required";
        html.Append($$"""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8">
            <meta name="viewport" content="width=device-width,initial-scale=1">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
            <title>AADE · Authorization report · {{status}}</title>
            <style>
            *{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#172d43;font:16px/1.5 system-ui,sans-serif}
            main{max-width:1040px;margin:auto;padding:40px 5%}header,summary{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
            header{justify-content:space-between;border-bottom:1px solid #c9d6e2;padding-bottom:16px}
            b{letter-spacing:.08em}h1{font-size:clamp(1.7rem,5vw,2.4rem);letter-spacing:-.04em;margin-bottom:4px}
            p,small{color:#455f74}p{margin:4px 0 16px}h2{font-size:1.2rem;margin:32px 0 12px}
            .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin-top:24px}
            .stats div,details,article{background:white;border:1px solid #d5e0eb;border-radius:10px;padding:16px}
            .stats div{display:flex;flex-direction:column;justify-content:space-between}
            .stats strong{font-size:2rem}.ok{color:#006452;background:#def5ec}.bad{color:#962f21;background:#ffebe5}
            .neutral{color:#205095;background:#e7effd}span{font-size:.85rem;padding:5px 10px;border-radius:6px;font-weight:650}
            details,article{margin:10px 0;overflow-wrap:anywhere}summary{cursor:pointer}summary strong{flex:1;min-width:160px}
            summary:before{content:'+';color:#49657e}details[open] summary:before{content:'−'}
            code{font-size:.9rem;white-space:break-spaces}details p,article p{margin:12px 0 0}footer{margin-top:36px}
            @media(max-width:680px){summary{display:grid;grid-template-columns:auto 1fr;gap:8px 12px}
            summary strong{min-width:0}summary code,summary span{grid-column:2;justify-self:start}summary span{max-width:100%} }
            @media print{main{padding:0}details,article{break-inside:avoid} }
            </style></head><body><main>
            <header><b>AADE &nbsp; / &nbsp; ASP.NET CORE</b><span class="{{(report.Passed ? "ok" : "bad")}}">{{status}}</span></header>
            <h1>Authorization test report</h1>
            <p>Each scenario compares one allowed request with one denied request.</p>
            <div class="stats">
            <div>Scenarios<strong>{{report.Scenarios.Count}}</strong></div>
            <div>Named denials verified<strong>{{report.Verified}}</strong></div>
            <div>Behavior only<strong>{{report.BehaviorMatched}}</strong></div>
            <div>Failed scenarios<strong>{{report.Failed}}</strong></div>
            </div>
            """);
        if (report.BaselineCompared)
        {
            html.Append("<h2>Baseline comparison</h2>");
            if (report.Changes.Count == 0) html.Append("<p>All approved definitions match.</p>");
            foreach (var c in report.Changes)
            {
                var tone = c.Kind == BaselineChange.Added ? "neutral" : "bad";
                html.Append($"""<article><span class="{tone}">{c.Kind}</span> <strong>{E(c.TestId)}</strong>""");
                html.Append("<p>Approved &nbsp; <code>");
                AppendDescription(html, c.Approved);
                html.Append("</code></p><p>Current &nbsp; <code>");
                AppendDescription(html, c.Current);
                html.Append("</code></p></article>");
                FlushBatch();
            }
        }
        html.Append("<h2>Scenario details</h2>");
        if (report.Scenarios.Count == 0) html.Append("<p>No authorization scenarios were recorded.</p>");
        // Preserve ordinal ID order within each group without sorting a second time.
        if (report.Failed > 0) AppendScenarios(passed: false);
        if (report.Failed < report.Scenarios.Count) AppendScenarios(passed: true);
        html.Append("<footer><small>Only recorded scenarios are evaluated. ");
        if (!report.BaselineCompared) html.Append("No baseline was supplied. ");
        html.Append("Behavior-only checks do not identify a denial reason.</small></footer></main></body></html>");
        writer?.Write(html);

        void AppendScenarios(bool passed)
        {
            foreach (var scenario in report.Scenarios)
            {
                var r = scenario.Result;
                if (r.Passed != passed) continue;
                var tone = !r.Passed ? "bad" : r.Denial is null ? "neutral" : "ok";
                html.Append($"""
                    <details{(r.Passed ? "" : " open")}><summary><strong>{E(scenario.Expected.TestId)}</strong>
                    <code>Allowed {r.AllowedStatus} · Denied {r.DeniedStatus}</code><span class="{tone}">{r.Verdict}</span></summary>
                    <p>Expected &nbsp; <code>
                    """);
                AppendDescription(html, scenario.Expected);
                html.Append($"</code></p><p>{E(r.Message)}</p></details>");
                FlushBatch();
            }
        }
    }
}
