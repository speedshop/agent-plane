package preview

import "html/template"

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in to preview | Agent Plane</title>
<style>
:root{--ink:#142d42;--fog:#ecf4f6;--sea:#006860;--slate:#476170;--paper:#fff}
*{box-sizing:border-box}
html{min-height:100%;background:linear-gradient(110deg,var(--fog),var(--paper))}
body{margin:0;color:var(--ink);font:17px/1.55 "Avenir Next","Trebuchet MS",sans-serif}
main{width:min(36rem,100% - 2.5rem);margin:clamp(2rem,11vh,7rem) auto}
header{display:flex;align-items:center;gap:.7rem;color:var(--sea);font-weight:700}
h1{font-size:clamp(1.9rem,6vw,2.75rem);line-height:1.15;letter-spacing:-.035em;margin:1.7rem 0 1.1rem}
p{margin:0 0 .9rem;color:var(--slate)}
code,input{font:15px/1.6 Monaco,Consolas,monospace}
code{display:block;background:var(--ink);color:var(--paper);padding:1.1rem 1.25rem;overflow-wrap:anywhere;user-select:all;border-radius:5px}
form{margin:1.5rem 0}
label{font-weight:600}
input{display:block;width:100%;font-size:16px;padding:.6rem .75rem;margin:.4rem 0 1.25rem;border:1px solid var(--slate);border-radius:4px}
button{background:var(--sea);color:var(--paper);padding:.65rem 1.3rem;font:inherit;font-weight:600;cursor:pointer;border:0;border-radius:4px}
:focus-visible{outline:3px solid var(--ink);outline-offset:3px}
</style></head><body><main>
<header><svg width="30" height="30" viewBox="0 0 30 30" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><path d="M9 4H3v22h6m12 0h6V4h-6M11 14v-3a4 4 0 0 1 8 0v3"/><rect x="9" y="14" width="12" height="9" rx="2" fill="currentColor"/></svg>Agent Plane</header>
<h1>Sign in to this preview</h1>
<p>Run this command in your terminal on the machine where you use <b>ap</b>. The challenge expires in two minutes.</p>
<code>ap preview login {{.ID}} {{.Challenge}}</code>
<form method="post" action="/.agent-plane/login" autocomplete="off">
<label for="proof">Paste the one-time response</label>
<input id="proof" name="proof" type="password" required pattern="[A-Za-z0-9_\-]{86}" autocomplete="off" spellcheck="false">
<button>Open preview</button></form>
</main></body></html>`))
