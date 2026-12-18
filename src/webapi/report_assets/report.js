const DATA = JSON.parse(document.getElementById('data').textContent);
const SEV = ['critical','high','medium','low','info'];
const SEVL = {critical:'Critical',high:'High',medium:'Medium',low:'Low',info:'Info'};
const CONF = ['confirmed','potential','conditional','theoretical','defense-in-depth'];
const CONFL = {'confirmed':'Confirmed','potential':'Potential','conditional':'Conditional','theoretical':'Theoretical','defense-in-depth':'Defense in depth','dependency':'Dependency','unrated':'Not rated'};
const css = v => getComputedStyle(document.querySelector('.viz-root')).getPropertyValue(v).trim();
const el = (tag, attrs={}, text) => { const e = document.createElement(tag); for (const [k,v] of Object.entries(attrs)) e.setAttribute(k,v); if (text!==undefined) e.textContent = text; return e; };
const svgEl = (tag, attrs={}) => { const e = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k,v] of Object.entries(attrs)) e.setAttribute(k,v); return e; };
const tip = el('div',{class:'tip',role:'status'}); document.querySelector('.viz-root').appendChild(tip);
function showTip(ev, lines){ tip.replaceChildren(...lines.map((l,i)=>{const d=el('div',{},l); if(i===0) d.style.fontWeight='600'; return d;})); tip.style.display='block'; moveTip(ev); }
function moveTip(ev){ const x=Math.min(ev.clientX+14, innerWidth-tip.offsetWidth-8), y=Math.min(ev.clientY+14, innerHeight-tip.offsetHeight-8); tip.style.left=x+'px'; tip.style.top=y+'px'; }
function hideTip(){ tip.style.display='none'; }
function hoverable(node, lines){ node.addEventListener('mousemove', e=>showTip(e, lines)); node.addEventListener('mouseleave', hideTip); }

// rounded-top bar path anchored to a baseline (4px data-end radius)
function barPath(x, y, w, h, horizontal){
  const r = Math.min(4, (horizontal? h : w)/2, horizontal? w : h);
  if (h<=0 || w<=0) return '';
  if (!horizontal) return `M${x},${y+h}V${y+r}Q${x},${y} ${x+r},${y}H${x+w-r}Q${x+w},${y} ${x+w},${y+r}V${y+h}Z`;
  return `M${x},${y}H${x+w-r}Q${x+w},${y} ${x+w},${y+r}V${y+h-r}Q${x+w},${y+h} ${x+w-r},${y+h}H${x}Z`;
}

// grouped vertical bars: categories x series
function groupedBars(host, cats, series, opts={}){
  const W=Math.max(300, host.clientWidth-32),H=230,m={t:22,r:8,b:28,l:30}, iw=W-m.l-m.r, ih=H-m.t-m.b;
  const max = Math.max(1, ...series.flatMap(s=>s.values));
  const svg = svgEl('svg',{viewBox:`0 0 ${W} ${H}`,width:'100%',role:'img','aria-label':opts.label||''});
  const ticks = niceTicks(max); const ymax = ticks[ticks.length-1];
  for (const t of ticks){ const y=m.t+ih-ih*t/ymax; svg.appendChild(svgEl('line',{x1:m.l,x2:W-m.r,y1:y,y2:y,stroke:t===0?css('--axis'):css('--grid'),'stroke-width':1}));
    const tx=svgEl('text',{x:m.l-6,y:y+3,'text-anchor':'end'}); tx.textContent=t; svg.appendChild(tx); }
  const gw = iw/cats.length, bw = Math.min(26, (gw-14)/series.length);
  cats.forEach((c,i)=>{
    const gx = m.l + i*gw + (gw - bw*series.length - 2*(series.length-1))/2;
    series.forEach((s,j)=>{
      const v=s.values[i], h=ih*v/ymax, x=gx+j*(bw+2), y=m.t+ih-h;
      const p=svgEl('path',{d:barPath(x,y,bw,h,false),fill:s.color}); svg.appendChild(p);
      if (v>0){ const t=svgEl('text',{x:x+bw/2,y:y-4,'text-anchor':'middle',class:'val'}); t.textContent=v; svg.appendChild(t); }
    });
    // full-column hit target (bigger than the marks), drawn last so it is on top
    const hit=svgEl('rect',{x:m.l+i*gw,y:m.t,width:gw,height:ih+m.b,fill:'transparent'}); hit.style.cursor='default';
    hit.addEventListener('mouseenter',()=>hit.setAttribute('fill',css('--wash'))); hit.addEventListener('mouseleave',()=>hit.setAttribute('fill','transparent'));
    svg.appendChild(hit); hoverable(hit,[c.label].concat(series.map(s=>`${s.name}: ${s.values[i]}`)));
    const t=svgEl('text',{x:m.l+i*gw+gw/2,y:H-8,'text-anchor':'middle'}); t.textContent=c.label; svg.appendChild(t);
  });
  host.appendChild(svg);
}

// horizontal bars: one bar per row, color per row
function hBars(host, rows, opts={}){
  const rowH=26, W=Math.max(300, host.clientWidth-32), lw=opts.labelWidth||130, m={t:4,r:34,b:4,l:lw}, H=m.t+m.b+rowH*rows.length, iw=W-m.l-m.r;
  const max=Math.max(1,...rows.map(r=>r.value));
  const svg=svgEl('svg',{viewBox:`0 0 ${W} ${H}`,width:'100%',role:'img','aria-label':opts.label||''});
  svg.appendChild(svgEl('line',{x1:m.l,x2:m.l,y1:m.t,y2:H-m.b,stroke:css('--axis'),'stroke-width':1}));
  rows.forEach((r,i)=>{
    const y=m.t+i*rowH+5, h=rowH-10, w=iw*r.value/max;
    const lab=svgEl('text',{x:m.l-8,y:y+h/2+4,'text-anchor':'end'}); lab.textContent=r.label; svg.appendChild(lab);
    if (r.value>0) svg.appendChild(svgEl('path',{d:barPath(m.l,y,Math.max(w,2),h,true),fill:r.color}));
    const v=svgEl('text',{x:m.l+w+6,y:y+h/2+4,class:'val'}); v.textContent=r.value; svg.appendChild(v);
    const hit=svgEl('rect',{x:0,y:y-5,width:W,height:rowH,fill:'transparent'}); svg.appendChild(hit);
    hit.addEventListener('mouseenter',()=>hit.setAttribute('fill',css('--wash'))); hit.addEventListener('mouseleave',()=>hit.setAttribute('fill','transparent'));
    hoverable(hit,[r.label, `${r.value} finding${r.value===1?'':'s'}`].concat(r.note?[r.note]:[]));
  });
  host.appendChild(svg);
}

// stacked horizontal bars (rows x segments), 2px surface gap between segments
function stackedBars(host, rows, segs, opts={}){
  const rowH=34, W=Math.max(400, host.clientWidth-32), lw=opts.labelWidth||150, m={t:4,r:40,b:4,l:lw}, H=m.t+m.b+rowH*rows.length, iw=W-m.l-m.r;
  const max=Math.max(1,...rows.map(r=>r.values.reduce((a,b)=>a+b,0)));
  const svg=svgEl('svg',{viewBox:`0 0 ${W} ${H}`,width:'100%',role:'img','aria-label':opts.label||''});
  rows.forEach((r,i)=>{
    const y=m.t+i*rowH+7, h=rowH-14; let x=m.l; const total=r.values.reduce((a,b)=>a+b,0);
    const lab=svgEl('text',{x:m.l-8,y:y+h/2+4,'text-anchor':'end'}); lab.textContent=r.label; svg.appendChild(lab);
    const nz = r.values.map((v,j)=>v>0?j:-1).filter(j=>j>=0); const last = nz[nz.length-1];
    r.values.forEach((v,j)=>{
      if (!v) return; const w=iw*v/max - 2;
      const node = j===last ? svgEl('path',{d:barPath(x,y,Math.max(w,1),h,true),fill:segs[j].color}) : svgEl('rect',{x,y,width:Math.max(w,1),height:h,fill:segs[j].color});
      svg.appendChild(node);
      if (w>16){ const t=svgEl('text',{x:x+w/2,y:y+h/2+4,'text-anchor':'middle',class:'val'}); t.style.fill = segs[j].ink||'#ffffff'; t.textContent=v; t.style.pointerEvents='none'; svg.appendChild(t); }
      x += w + 2;
    });
    const tt=svgEl('text',{x:x+4,y:y+h/2+4,class:'val'}); tt.textContent=total; svg.appendChild(tt);
    // whole-row hover target (label, segments, gaps and empty space), drawn on top
    const hit=svgEl('rect',{x:0,y:y-7,width:W,height:rowH,fill:'transparent'});
    hit.addEventListener('mouseenter',()=>hit.setAttribute('fill',css('--wash'))); hit.addEventListener('mouseleave',()=>hit.setAttribute('fill','transparent'));
    svg.appendChild(hit);
    hoverable(hit,[r.label].concat(r.values.map((v,j)=>v?`${segs[j].name}: ${v}`:null).filter(Boolean), [`Total: ${total}`]));
  });
  host.appendChild(svg);
}

function niceTicks(max){ const step = max<=5?1: max<=10?2: max<=25?5: max<=50?10: Math.ceil(max/50)*10; const out=[]; for(let v=0; v<=max+step-1 && out.length<12; v+=step) out.push(v); if (out[out.length-1]<max) out.push(out[out.length-1]+step); return out; }
function legend(host, items){ const lg=el('div',{class:'legend'}); for (const it of items){ const s=el('span'); const i=el('i'); i.style.background=it.color; s.append(i, it.name); lg.appendChild(s);} host.appendChild(lg); }
// chips use the CSS variable itself, so they follow a theme change without being rebuilt
function sevChip(s){ const c=el('span',{class:'chip'}); const i=el('i'); i.style.background=`var(--sev-${s})`; c.append(i, SEVL[s]||s); return c; }
// each chart draws into its own box; a resize or theme change redraws only the charts,
// so tables keep their filters, search, sorting and opened rows
const CHARTS=[];
function drawChart(host, draw){ const box=el('div',{class:'chartbox'}); host.appendChild(box); const run=()=>{ box.replaceChildren(); draw(box); }; CHARTS.push(run); run(); }
function count(list, key, val){ return list.filter(f=>f[key]===val).length; }

const sevSegs = () => SEV.map(s=>({name:SEVL[s], color:css('--sev-'+s), ink: (s==='medium'||s==='info'||s==='low')?'#0b0b0b':'#ffffff'}));

function tiles(host, items){ const t=el('div',{class:'tiles'}); for (const it of items){ const d=el('div',{class:'tile'}); d.append(el('div',{class:'k'},it.k), el('div',{class:'v'},String(it.v))); if(it.n) d.append(el('div',{class:'n'},it.n)); t.appendChild(d);} host.appendChild(t); }

// ---------- plain-language explanations (developer audience) ----------
const PATHS = DATA.paths || {proof:'deliverables/harnesses/', patches:'deliverables/patches/'};
const PROOF = {
  'confirmed': ['Demonstrated', 'A proof script reproduced the issue against the code.'],
  'not_testable': ['Not demonstrated', 'Could not be reproduced automatically (it typically needs a running application or a specific configuration). The finding is based on code analysis.'],
  'false_positive': ['Not reproducible', 'The proof did not reproduce the issue: treat it as unlikely.'],
  'partial': ['Partly demonstrated', 'A proof script ran, but it does not show the complete attack: see "Why this rating".'],
  'unconfirmed': ['Not attempted', 'No proof was attempted: the finding comes from code analysis only.'],
};
const CONFD = {
  'confirmed': 'The evidence establishes the issue in the default setup.',
  'potential': 'Strong evidence in the code, not fully demonstrated.',
  'conditional': 'Real, but only with a specific configuration or deployment (see "Only if" in the finding).',
  'theoretical': 'The weak pattern exists, but no realistic way to exploit it was found.',
  'defense-in-depth': 'Not exploitable on its own: a hardening recommendation.',
};
const SEVD = {
  critical: 'Severe impact, exploitable without special conditions (for example remote code execution or full takeover). Fix immediately.',
  high: 'Significant impact, or easy to exploit. Fix soon.',
  medium: 'Limited impact, or needs specific preconditions.',
  low: 'Minor impact.',
  info: 'No direct security impact; for information.',
};
function fixText(x){
  if (!x.fix_branch) return '';
  if (x.fix_status==='pass') return 'Fix verified.';
  if (x.fix_status==='fail') return 'Fix incomplete: the proof still reproduces the issue after the patch. Do not rely on this patch as it is.';
  // the fix check is per patch: a shared patch's failed run says nothing about a finding without its own proof script
  if (x.fix_method==='harness_error' && x.proof_script) return 'Not verified: the proof script could not run in the scan environment. Apply the patch and run it yourself.';
  return 'Not verified: no proof script for this finding. Review and test the patch yourself.';
}
const FIXNOTE = 'Vigilo proposes a patch for most code findings: one patch per finding, or per group of related findings. After patching, it re-runs the finding\'s proof script where one exists. "Fix verified" means the proof no longer reproduces the issue; "fix incomplete" means it still does. Many patches could not be verified automatically, because the project\'s build tools were not available in the scan environment or no proof script exists. Review every patch before applying it, starting with the incomplete ones.';
const DEPINTRO = 'Known vulnerabilities (CVEs) in the third-party libraries this project uses. Each one is rated by whether the vulnerable part of the library is actually reachable from this application: a critical CVE in a library function the application never calls is rated low or informational. The usual fix is to upgrade the library to the "Fixed in" version.';

function guide(root, overview, inline){
  // collapsed by default: the explanations are there when needed, without pushing the results down
  const g=el('details',{class:'card guide'}); g.append(el('summary',{}, inline ? 'Show the explanations: severity, confidence, proof scripts and fix checks' : 'How to read this report'));
  const intro = overview
    ? 'Vigilo assessed the source code of each repository below: it mapped the code, looked for security weaknesses, tried to demonstrate each one with a small proof script, and proposed patches. Open a repository for its full details.'
    : 'Vigilo assessed the source code of this repository: it mapped the code, looked for security weaknesses, tried to demonstrate each one with a small proof script, and proposed patches. The report has two parts: issues in the application\'s own code, and known vulnerabilities in the libraries it depends on.';
  g.append(el('p',{},intro));
  const sec=(title, rows)=>{ g.append(el('h4',{},title)); const dl=el('dl',{class:'gl'}); rows.forEach(([k,v,chip])=>{ const dt=el('dt'); if (chip) dt.append(sevChip(chip)); else dt.append(k); dl.append(dt, el('dd',{},v)); }); g.append(dl); };
  sec('Severity: how serious the issue is', SEV.map(s=>[SEVL[s], SEVD[s], s]));
  sec('Confidence: how certain the finding is', CONF.map(k=>[CONFL[k], CONFD[k]]));
  sec('Proof: whether the issue was reproduced', Object.values(PROOF).map(([l,d])=>[l,d]));
  g.append(el('h4',{},'Proof scripts and fix checks'));
  g.append(el('p',{class:'gp'},`For many findings, Vigilo wrote a small proof script that tries to reproduce the issue against the code. It prints VIGILO_RESULT: VULNERABLE when the issue is reproduced, or NOT_VULNERABLE when it is not. The scripts are in the ${PATHS.proof} folder, named after the finding (for example VG-002_harness.py), and some rely on helper files in the same folder.`));
  g.append(el('p',{class:'gp'},`After proposing a patch (in the ${PATHS.patches} folder), Vigilo re-runs the proof script on the patched code. There are four possible outcomes:`));
  const dl=el('dl',{class:'gl'});
  [['Fix verified','The proof script now prints NOT_VULNERABLE: the patch removes the issue the proof demonstrated.'],
   ['Fix incomplete','The proof script still prints VULNERABLE: the patch does not fully fix the issue.'],
   ['Not verified: proof could not run','The proof script failed to run in the scan environment (for example, the project\'s build tools or runtime were missing). Apply the patch and run the proof script yourself.'],
   ['Not verified: no proof script','No proof script exists for this finding, so the patch was only checked to apply cleanly. Review and test it yourself.']
  ].forEach(([k,v])=>dl.append(el('dt',{},k), el('dd',{},v)));
  g.append(dl);
  g.append(el('h4',{},'Grouped findings, hardening and the Reviewed column'));
  g.append(el('p',{class:'gp'},'Related findings are reported together as one issue, as in Vigilo\'s own report: the other findings of the group are listed under "Also tracked as". Weaknesses that Vigilo did not count as issues are listed separately under "Hardening recommendations".'));
  g.append(el('p',{class:'gp'},'Tick "Reviewed" on the findings you have looked at, to keep track. The ticks are saved in this browser only; they are not shared and do not change the report.'));
  g.append(el('p',{class:'note'},'Click any row in the tables to see the evidence: where the issue is, how it can be exploited, the proof, and the proposed patch.'));
  root.appendChild(g);
}

// official CWE names (MITRE); unknown ids are shown with a link only
const CWE_NAMES = {"15": "External Control of System or Configuration Setting", "20": "Improper Input Validation", "22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')", "78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')", "79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')", "94": "Improper Control of Generation of Code ('Code Injection')", "113": "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')", "180": "Incorrect Behavior Order: Validate Before Canonicalize", "200": "Exposure of Sensitive Information to an Unauthorized Actor", "209": "Generation of Error Message Containing Sensitive Information", "284": "Improper Access Control", "285": "Improper Authorization", "287": "Improper Authentication", "288": "Authentication Bypass Using an Alternate Path or Channel", "294": "Authentication Bypass by Capture-replay", "295": "Improper Certificate Validation", "297": "Improper Validation of Certificate with Host Mismatch", "306": "Missing Authentication for Critical Function", "307": "Improper Restriction of Excessive Authentication Attempts", "311": "Missing Encryption of Sensitive Data", "319": "Cleartext Transmission of Sensitive Information", "327": "Use of a Broken or Risky Cryptographic Algorithm", "330": "Use of Insufficiently Random Values", "345": "Insufficient Verification of Data Authenticity", "346": "Origin Validation Error", "347": "Improper Verification of Cryptographic Signature", "352": "Cross-Site Request Forgery (CSRF)", "384": "Session Fixation", "400": "Uncontrolled Resource Consumption", "409": "Improper Handling of Highly Compressed Data (Data Amplification)", "434": "Unrestricted Upload of File with Dangerous Type", "441": "Unintended Proxy or Intermediary ('Confused Deputy')", "444": "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')", "502": "Deserialization of Untrusted Data", "522": "Insufficiently Protected Credentials", "532": "Insertion of Sensitive Information into Log File", "601": "URL Redirection to Untrusted Site ('Open Redirect')", "611": "Improper Restriction of XML External Entity Reference", "613": "Insufficient Session Expiration", "639": "Authorization Bypass Through User-Controlled Key", "668": "Exposure of Resource to Wrong Sphere", "674": "Uncontrolled Recursion", "706": "Use of Incorrectly-Resolved Name or Reference", "749": "Exposed Dangerous Method or Function", "770": "Allocation of Resources Without Limits or Throttling", "776": "Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')", "798": "Use of Hard-coded Credentials", "841": "Improper Enforcement of Behavioral Workflow", "862": "Missing Authorization", "863": "Incorrect Authorization", "916": "Use of Password Hash With Insufficient Computational Effort", "918": "Server-Side Request Forgery (SSRF)", "942": "Permissive Cross-domain Policy with Untrusted Domains", "1021": "Improper Restriction of Rendered UI Layers or Frames", "1333": "Inefficient Regular Expression Complexity"};
function cweNode(v){
  const d=el('span'); (String(v||'').match(/CWE-\d+/g)||[]).forEach((id,i)=>{ if(i) d.append(el('br'));
    const a=el('a',{href:`https://cwe.mitre.org/data/definitions/${id.slice(4)}.html`,target:'_blank',rel:'noopener noreferrer'},id);
    d.append(a); const n=CWE_NAMES[id.slice(4)]; if (n) d.append(`: ${n}`); });
  return d.childNodes.length ? d : null;
}

// ---------- per-repository page: table of contents + sections ----------
function section(content, id, title, lead){ const sct=el('section',{id, class:'sec'}); sct.append(el('h2',{},title)); if (lead) sct.append(el('p',{class:'lead'},lead)); content.appendChild(sct); return sct; }
function htmlBlock(html){ const d=el('div',{class:'md prose'}); d.innerHTML=html; return d; }  // markdown rendered server-side with raw HTML disabled
function findingLink(id){
  const a=el('a',{href:'#f-'+id, class:'fid'}, id);
  a.addEventListener('click', ev=>{ ev.preventDefault(); openFinding(id); });
  return a;
}
// reported issues = Vigilo's table rows; grouped findings live inside their lead; the rest is hardening
const isReported = f => !f.member_of && !f.hardening && !f.accepted_risk;
const isHardening = f => !f.member_of && f.hardening && !f.accepted_risk;
const demonstrated = f => (f.demonstrated_by||[]).length>0;
const LEAD_OF = Object.fromEntries((DATA.findings||(DATA.repos||[]).flatMap(r=>r.findings)).filter(f=>f.member_of).map(f=>[f.id, f.member_of]));
const TABLE_OF={};   // finding id -> resets the filters of the table that lists it
function openFinding(id){
  id = LEAD_OF[id] || id;
  let row=document.getElementById('f-'+id);
  if (!row && TABLE_OF[id]){ TABLE_OF[id](); row=document.getElementById('f-'+id); }
  if (!row) return;
  if (row.getAttribute('aria-expanded')!=='true') row.click();
  row.scrollIntoView({behavior:'smooth', block:'start'});
}
function summarySentence(R, code, dep){
  const sc=s=>count(code,'severity',s), parts=SEV.filter(s=>sc(s)).map(s=>`${sc(s)} ${SEVL[s].toLowerCase()}`);
  const shown=code.filter(f=>f.prover==='confirmed').length, depSevere=dep.filter(f=>f.severity==='critical'||f.severity==='high').length;
  const v=R.fix_verification||{};
  return [
    `Vigilo found ${code.length} issue${code.length===1?'':'s'} in the application's own code (${parts.join(', ')||'none'}). ` +
    (sc('critical') ? '' : 'None was rated critical. ') +
    `${shown} ${shown===1?'was':'were'} demonstrated with a proof script; the others are based on code analysis, and ${count(code,'confidence','conditional')} only appl${count(code,'confidence','conditional')===1?'ies':'y'} under a specific configuration or deployment.`,
    `It also found ${dep.length} known vulnerabilit${dep.length===1?'y':'ies'} in third-party libraries; ${depSevere} ${depSevere===1?'is':'are'} rated critical or high for this application, taking into account whether the vulnerable code is reachable.`,
    `Vigilo proposed ${R.fix_branches} patch${R.fix_branches===1?'':'es'} covering ${R.fix_findings} finding${R.fix_findings===1?'':'s'}: ${v.pass||0} fix${(v.pass||0)===1?' was':'es were'} verified automatically, ${v.fail||0} ${(v.fail||0)===1?'is':'are'} incomplete and ${v.not_tested||0} could not be verified automatically. All patches need review before they are applied.`,
  ];
}

function renderRepo(R){
  const app=document.getElementById('app'); const code=R.findings.filter(f=>f.source==='code'&&isReported(f)), dep=R.findings.filter(f=>f.source==='dependency'&&isReported(f)), hard=R.findings.filter(isHardening);
  const layout=el('div',{class:'layout'}), nav=el('nav',{class:'toc','aria-label':'Contents'}), content=el('div',{class:'content'});
  layout.append(nav, content); app.appendChild(layout);
  const M=R.meta||{}, C=R.context||{};

  // 1. assessment details
  const about=section(content,'about','Assessment details');
  const dl=el('dl',{class:'facts'});
  const fact=(k,v,mono)=>{ if(!v) return; dl.append(el('dt',{},k)); dl.append(el('dd',mono?{class:'mono'}:{},v)); };
  fact('Repository', R.name); fact('Branch', M.branch, true); fact('Commit', M.commit, true); fact('Source', M.source || (M.archive && `${M.archive} (uploaded archive)`), true);
  fact('Assessment date', R.date); fact('AI model', (R.models||[]).join(', '), true); fact('Method', R.live_target
    ? `White-box: automated analysis of the source code by Vigilo, with tests against a running instance (${R.live_target}). Nothing was changed in the repository.`
    : 'White-box: automated analysis of the source code by Vigilo. No running instance was tested and nothing was changed in the repository.');
  about.appendChild(dl);

  // 2. executive summary: the numbers once (tiles), one bottom line, then the main risks
  const sum=section(content,'summary','Executive summary');
  const severe=code.filter(f=>f.severity==='critical'||f.severity==='high'), depSevere=dep.filter(f=>f.severity==='critical'||f.severity==='high');
  tiles(sum, [
    {k:'Issues in the code', v:code.length, n:`${code.filter(demonstrated).length} demonstrated with a proof`},
    {k:'Critical or high in the code', v:severe.length, n:'issues in the application\'s own code rated critical or high'},
    R.dependencies_checked===false
      ? {k:'Dependency issues', v:'—', n:'third-party libraries were not checked in this run'}
      : {k:'Dependency issues', v:dep.length, n:`${depSevere.length} critical or high`},
    {k:'Proposed patches', v:R.fix_branches, n:`covering ${R.fix_findings} finding${R.fix_findings===1?'':'s'}`},
  ]);
  const cond=count(code,'confidence','conditional');
  const prose=el('div',{class:'prose'});
  prose.append(el('p',{class:'bottom'}, (severe.length
      ? `Bottom line: start with the ${severe.length} critical or high issue${severe.length===1?'':'s'} in the code listed under Key observations. `
      : 'Bottom line: no issue in the code is rated critical or high. ')
    + `${cond} of the ${code.length} issues in the code only apply under a specific configuration or deployment. `
    + (R.dependencies_checked===false ? 'Third-party libraries were not checked in this run.'
      : depSevere.length ? `${depSevere.length} librar${depSevere.length===1?'y needs':'ies need'} an upgrade soon.` : 'No library needs an urgent upgrade.')));
  (R.risks_html||[]).forEach(h=>prose.appendChild(htmlBlock(h)));
  sum.appendChild(prose);

  // 3. key observations
  const obs=section(content,'observations','Key observations');
  const MAXFIRST=8;
  const capped=(list, render)=>{ const ul=el('ul',{class:'fixfirst'}); list.slice(0,MAXFIRST).forEach(f=>{ const li=el('li'); render(li,f); ul.appendChild(li); });
    if (list.length>MAXFIRST){ const li=el('li',{class:'note'}); const a=el('a',{href:'#code'},`and ${list.length-MAXFIRST} more in the table below`); a.addEventListener('click',ev=>{ ev.preventDefault(); document.getElementById('code').scrollIntoView({behavior:'smooth'}); }); li.append(a); ul.appendChild(li); }
    return ul; };
  if (severe.length){
    const c=el('div',{class:'card'}); c.append(el('h3',{},'Fix first: critical and high issues in the code'));
    c.appendChild(capped(severe, (li,f)=>li.append(sevChip(f.severity), ' ', findingLink(f.id), ' ', el('span',{},f.title), el('span',{class:'note'},` — ${CONFL[f.confidence]||f.confidence}${demonstrated(f)?', demonstrated':''}`))));
    obs.appendChild(c);
  }
  if (depSevere.length){
    const c=el('div',{class:'card'}); c.append(el('h3',{},'Libraries to upgrade first'));
    c.appendChild(capped(depSevere, (li,f)=>li.append(sevChip(f.severity), ' ', findingLink(f.id), ' ', el('span',{class:'mono'},f.package), el('span',{class:'note'},f.fixed_version?` — upgrade to ${f.fixed_version} or later`:''))));
    obs.appendChild(c);
  }
  if ((R.root_causes||[]).length){
    obs.append(el('h3',{class:'sub3'},'Underlying causes'));
    if ((R.priorities_html||[]).length) R.priorities_html.forEach(h=>obs.appendChild(htmlBlock(h)));
    else obs.append(el('p',{class:'lead'},'Patterns behind several findings at once. Fixing a cause addresses all the findings linked to it, and prevents similar ones.'));
    const g=el('div',{class:'causes'});
    R.root_causes.forEach((rc,i)=>{
      const c=el('div',{class:'card cause'}); c.append(el('h3',{},`${i+1}. ${rc.title}`), htmlBlock(rc.desc_html));
      if (rc.remediation_html){ const r=el('div',{class:'remed'}); r.append(el('div',{class:'k'},'What to do'), htmlBlock(rc.remediation_html)); c.appendChild(r); }
      if (rc.affected.length){ const a=el('div',{class:'affected'}); a.append(el('span',{class:'k'},'Findings: ')); rc.affected.forEach((id,k)=>{ if(k) a.append(' '); a.append(findingLink(id)); }); c.appendChild(a); }
      g.appendChild(c);
    });
    obs.appendChild(g);
  }

  // 4. audit objective and scope (the method is stated once, in the assessment details)
  const objv=section(content,'objective','Audit objective and scope');
  const op=el('div',{class:'prose'});
  op.append(el('p',{},`The objective of this assessment was to identify security weaknesses in the source code of ${R.name}${M.commit?' at the commit above':''} that an attacker could exploit, to rate each one by how serious and how certain it is, to demonstrate it where possible, and to propose a fix. The whole repository was in scope, including configuration, deployment files${R.dependencies_checked===false?'. Third-party dependencies were not checked in this run.':' and third-party dependencies.'}`));
  if ((R.scope_html||[]).length){ op.append(el('h3',{class:'sub3'},'What was examined')); R.scope_html.forEach(h=>op.appendChild(htmlBlock(h))); }
  objv.appendChild(op);
  if (C.description || (C.focus||[]).length || (C.avoid||[]).length){
    const c=el('div',{class:'card'});
    if (C.description){ c.append(el('h3',{},'Context given to Vigilo'), el('p',{},C.description)); }
    if ((C.focus||[]).length){ c.append(el('h3',{},'Areas prioritised')); const ul=el('ul'); C.focus.forEach(x=>ul.append(el('li',{},x))); c.append(ul, el('p',{class:'note'},'These areas set the order of the work; nothing was excluded, and the rest of the code was reviewed as well.')); }
    if ((C.avoid||[]).length){ c.append(el('h3',{},'Instructions')); const ul=el('ul'); C.avoid.forEach(x=>ul.append(el('li',{},x))); c.append(ul); }
    objv.appendChild(c);
  }

  // 5. how to read
  const gd=section(content,'guide','How to read this report'); guide(gd, false, true);

  // 6. code issues
  const cs=section(content,'code','Issues in the code','Weaknesses found in the application\'s own source code.');
  const g=el('div',{class:'grid2'}); cs.appendChild(g);
  const card=(title, desc)=>{ const c=el('div',{class:'card'}); c.append(el('h3',{},title), el('div',{class:'desc'},desc)); g.appendChild(c); return c; };
  const c1=card('By severity','How serious each issue is'), c2=card('By confidence','How certain each finding is'), c3=card('By category','Type of weakness'), c4=card('Fix checks','Whether each proposed patch was verified');
  drawChart(c1, b=>hBars(b, SEV.map(s=>({label:SEVL[s], value:count(code,'severity',s), color:css('--sev-'+s), note:SEVD[s]})), {label:'Code issues by severity', labelWidth:90}));
  drawChart(c2, b=>hBars(b, CONF.map((k,i)=>({label:CONFL[k], value:count(code,'confidence',k), color:css('--ord-'+(i+1)), note:CONFD[k]})), {label:'Code issues by confidence'}));
  drawChart(c3, b=>hBars(b, [...new Set(code.map(f=>f.category))].map(k=>({label:k, value:count(code,'category',k), color:css('--series-1')})).sort((a,b)=>b.value-a.value), {label:'Code issues by category'}));
  const v=R.fix_verification||{}, fl=el('div',{class:'fixstats'});
  [['Fix verified',v.pass||0],['Fix incomplete',v.fail||0],['Not verified',v.not_tested||0]].forEach(([k,n])=>{ const d=el('div'); d.append(el('div',{class:'k'},k), el('div',{class:'v'},String(n))); fl.appendChild(d); });
  c4.append(fl, el('p',{class:'note'},`Outcome of re-running the proof scripts on the ${R.fix_branches} proposed patch${R.fix_branches===1?'':'es'}. Review every patch before applying it, starting with the incomplete ones. The outcomes are explained under "How to read this report".`));
  codeTable(cs, code, false);

  // 7. dependencies
  const ds=section(content,'deps','Dependency (supply-chain) issues', DEPINTRO);
  if (R.dependencies_checked===false) ds.append(el('p',{class:'note'},'Third-party libraries were not checked in this run (no supply-chain analysis).'));
  else depTable(ds, dep, false);

  // 8. hardening recommendations (Vigilo keeps them out of its findings table and counts)
  if (hard.length){
    const hs=section(content,'hardening','Hardening recommendations','Weaknesses Vigilo did not count as reported issues: not exploitable as found, contained by the deployment, or library vulnerabilities whose vulnerable code the application does not reach. Worth fixing when convenient.');
    const cols=[{k:'id',l:'ID',mono:true}, {k:'severity',l:'Severity',render:chipCell}, {k:'title',l:'Recommendation'}, {k:'kind',l:'Kind'}, {k:'where',l:'Package or location',mono:true}];
    table(hs, hard.map(f=>({...f, kind: f.source==='dependency'?'Dependency':'Code', where: f.package||f.location})), cols, ['12%','10%','40%','11%','27%'],
      [['Severity','severity',SEV.map(s=>({v:s,l:SEVL[s]}))]], ['id','title','where','cves'], 'Search…');
  }

  // 8b. accepted risks: decisions the repository records in .vigilo/accepted-risks.yml
  const AR=R.accepted_risks;
  if (AR){
    const acc=R.findings.filter(f=>f.accepted_risk), byId=Object.fromEntries((AR.entries||[]).map(e=>[e.id,e]));
    const as=section(content,'accepted','Accepted risks',`Behaviour the repository documents as accepted by design (${AR.source||'.vigilo/accepted-risks.yml'}). Findings that lie fully inside one of these decisions are listed here and not counted as issues; anything beyond an accepted scope is reported as a normal issue.`);
    for (const e of AR.entries||[]){
      const c=el('div',{class:'card'}); c.append(el('h3',{},`${e.title} (${e.id})`));
      const dl2=el('dl',{class:'facts'}); const f2=(k,v,mono)=>{ if(!v) return; dl2.append(el('dt',{},k), el('dd',mono?{class:'mono'}:{},v)); };
      f2('Routes',(e.routes||[]).join(', '),true); f2('Components',(e.components||[]).join(', ')); f2('Files',(e.files||[]).join(', '),true);
      f2('Exposure',e.exposure); f2('Rationale',e.rationale); f2('Reference',e.reference,true);
      f2('Accepted',[e.accepted_by,e.accepted_on].filter(Boolean).join(', '));
      f2('Review by',e.review_by ? e.review_by+(e.review_overdue?' (the review date has passed: confirm the decision still holds)':'') : '');
      c.appendChild(dl2);
      if ((e.findings||[]).length){ const a=el('p',{class:'affected'}); a.append(el('span',{class:'k'},'Matched in this run: ')); e.findings.forEach((id,k)=>{ if(k) a.append(' '); a.append(findingLink(id)); }); c.appendChild(a); }
      else c.append(el('p',{class:'note'},'No finding of this run matched this decision. The code may have changed: check whether it is still needed.'));
      as.appendChild(c);
    }
    if (acc.length){
      const cols=[{k:'id',l:'ID',mono:true}, {k:'severity',l:'Severity',render:chipCell}, {k:'title',l:'Finding'}, {k:'risk',l:'Accepted risk'}, {k:'location',l:'Location',mono:true}];
      table(as, acc.map(f=>({...f, risk:(byId[f.accepted_risk]||{}).title||f.accepted_risk})), cols, ['12%','10%','36%','20%','22%'],
        [['Severity','severity',SEV.map(s=>({v:s,l:SEVL[s]}))]], ['id','title','location','risk'], 'Search…');
    }
    if ((AR.problems||[]).length){ const c=el('div',{class:'card'}); c.append(el('h3',{},'Entries that could not be applied')); const ul=el('ul'); AR.problems.forEach(p=>ul.append(el('li',{},p))); c.append(ul); as.appendChild(c); }
  }

  // 9. the files that come with the report
  if (DATA.standalone){   // a single downloaded file: the material is in the code-owner package
    const fs=section(content,'files','Files with this report','The proposed patches, the proof scripts and Vigilo\'s raw reports are not inside this file. Download them from the run page in Vigilo: Download report > Package for code owners (.zip), which also contains this report.');
  } else {
  const fs=section(content,'files','Files with this report','In the same folder as this page. This page is the main report; the source reports are complementary.');
  const fl2=el('dl',{class:'facts'});
  [[PATHS.patches,'The proposed patches, one file per finding or group of findings (named after the findings).'],
   [PATHS.proof,'The proof scripts, named after the finding (for example VG-002_harness.py). They print VIGILO_RESULT: VULNERABLE or NOT_VULNERABLE.'],
   [PATHS.full,'Vigilo\'s original assessment report (markdown), from which this page is generated. Complementary: this page presents its findings and analysis; it also holds the complete original text, such as the coverage notes.'],
   [PATHS.remediation,'Vigilo\'s original report on the proposed patches (markdown). Complementary.']
  ].forEach(([k,v])=>{ if(!k) return; fl2.append(el('dt',{class:'mono'},k), el('dd',{},v)); });
  fs.appendChild(fl2);
  }

  // table of contents, with the current section highlighted
  nav.append(el('div',{class:'toc-title'},'Contents'));
  const links=[...content.querySelectorAll('section.sec')].map((sec,i)=>{ const a=el('a',{href:'#'+sec.id},`${i+1}. ${sec.querySelector('h2').textContent}`); a.addEventListener('click',ev=>{ ev.preventDefault(); const d=sec.querySelector('details.guide'); if (d) d.open=true; sec.scrollIntoView({behavior:'smooth'}); history.replaceState(null,'','#'+sec.id); }); nav.appendChild(a); return [sec,a]; });
  const mark=()=>{ let cur=links[0]; for (const l of links) if (l[0].getBoundingClientRect().top < 140) cur=l; links.forEach(l=>l[1].classList.toggle('on', l===cur)); };
  addEventListener('scroll', mark, {passive:true}); mark();
}

// generic sortable, filterable table with expandable rows
// per run (a run id when known), so two reports of the same commit keep separate ticks
const REVIEW_KEY='vigilo-reviewed:'+(DATA.run_key||(DATA.meta&&DATA.meta.commit)||'')+':'+(DATA.name||'overview');
const rid = x => (x.repo ? x.repo+'/' : '')+x.id;
function reviewedSet(){ try { return new Set(JSON.parse(localStorage.getItem(REVIEW_KEY)||'[]')); } catch(e){ return new Set(); } }
function setReviewed(key, on){ const s=reviewedSet(); if (on) s.add(key); else s.delete(key); try { localStorage.setItem(REVIEW_KEY, JSON.stringify([...s])); } catch(e){} }

function table(root, all, cols, widths, filters, searchKeys, placeholder){
  const f=el('div',{class:'filters'}); root.appendChild(f);
  const rv=el('select',{'aria-label':'Review status'}); [['','Review: all'],['yes','Reviewed'],['no','Not reviewed']].forEach(([v,l])=>rv.append(el('option',{value:v},l)));
  const sel=filters.map(([label,key,opts])=>{ const s=el('select',{'aria-label':label}); s.append(el('option',{value:''},label+': all')); for (const o of opts) s.append(el('option',{value:o.v},o.l)); f.appendChild(s); return [s,key]; });
  f.appendChild(rv);
  const q=el('input',{type:'search',placeholder,'aria-label':'Search'}); f.appendChild(q);
  const n=el('span',{class:'note'}); f.appendChild(n);
  const t=el('table',{class:'findings'}); const cg=el('colgroup'); const c0=el('col'); c0.style.width='6%'; cg.appendChild(c0); widths.forEach(w=>{const c=el('col'); c.style.width=`calc(${w} * 0.94)`; cg.appendChild(c);}); t.appendChild(cg);
  const th=el('thead'); const tr=el('tr'); th.appendChild(tr); t.appendChild(th); const tb=el('tbody'); t.appendChild(tb); root.appendChild(t);
  let sortKey='severity', dir=1; const rank={...Object.fromEntries(SEV.map((s,i)=>[s,i])), ...Object.fromEntries(CONF.map((s,i)=>[s,i]))};
  tr.appendChild(el('th',{scope:'col',class:'rvh',title:'Tick the findings you have reviewed. Saved in this browser only.'},'Reviewed'));
  cols.forEach(c=>{ const h=el('th',{scope:'col'}); const b=el('button',{type:'button',class:'sortbtn'},c.l); b.addEventListener('click',()=>{ dir = sortKey===c.k ? -dir : 1; sortKey=c.k; draw(); }); h.appendChild(b); tr.appendChild(h); });
  const val=(x,k)=>(k==='severity'||k==='confidence') ? (rank[x[k]]??99) : String(x[k]||'').toLowerCase();
  function draw(){
    [...tr.children].slice(1).forEach((h,i)=>h.setAttribute('aria-sort', cols[i].k===sortKey ? (dir>0?'ascending':'descending') : 'none'));
    const term=q.value.trim().toLowerCase(), done=reviewedSet();
    const rows=all.filter(x=>sel.every(([s,k])=>!s.value||x[k]===s.value) && (!term||searchKeys.concat(['member_ids']).map(k=>x[k]||'').join(' ').toLowerCase().includes(term))
        && (!rv.value || (rv.value==='yes') === done.has(rid(x))))
      .sort((a,b)=>{ const va=val(a,sortKey), vb=val(b,sortKey); return (va>vb?1:va<vb?-1:0)*dir; });
    const nDone=all.filter(x=>done.has(rid(x))).length;
    n.textContent=`${rows.length} of ${all.length} shown · ${nDone} of ${all.length} reviewed`; tb.replaceChildren();
    if (!rows.length){ const r=el('tr'); r.append(el('td',{colspan:String(cols.length+1),class:'note'},all.length?'No matching findings.':'None found.')); tb.append(r); return; }
    for (const x of rows){
      const r=el('tr',{class:'row',tabindex:'0','aria-expanded':'false',id:'f-'+x.id});
      const td0=el('td',{class:'rv'}), cb=el('input',{type:'checkbox','aria-label':`Mark ${x.id} as reviewed`});
      cb.checked=done.has(rid(x)); if (cb.checked) r.classList.add('done');
      cb.addEventListener('click',ev=>ev.stopPropagation()); cb.addEventListener('keydown',ev=>ev.stopPropagation());
      cb.addEventListener('change',()=>{ setReviewed(rid(x), cb.checked); r.classList.toggle('done', cb.checked); const d2=reviewedSet(); n.textContent=`${tb.querySelectorAll('tr.row').length} of ${all.length} shown · ${all.filter(y=>d2.has(rid(y))).length} of ${all.length} reviewed`; });
      td0.append(cb); r.append(td0);
      cols.forEach(c=>{ const td=el('td',c.mono?{class:'mono'}:{}); const v=c.render? c.render(x) : (x[c.k]||''); if (v instanceof Node) td.append(v); else td.textContent=v; r.append(td); });
      const d=el('tr',{class:'detail'}); d.hidden=true; const dc=el('td',{colspan:String(cols.length+1)}); d.appendChild(dc);
      const toggle=()=>{ if (!dc.firstChild) dc.appendChild(detail(x)); d.hidden=!d.hidden; r.setAttribute('aria-expanded', String(!d.hidden)); };
      r.addEventListener('click',toggle); r.addEventListener('keydown',e=>{ if(e.key==='Enter'||e.key===' '){ e.preventDefault(); toggle(); }});
      tb.append(r,d);
    }
  }
  sel.forEach(([s])=>s.addEventListener('change',draw)); rv.addEventListener('change',draw); q.addEventListener('input',draw); draw();
  // links to a finding hidden by this table's filters show everything again first
  const reset=()=>{ sel.forEach(([s])=>{ s.value=''; }); rv.value=''; q.value=''; draw(); };
  all.forEach(x=>{ TABLE_OF[x.id]=reset; });
}
// final confidence, with a marker when a proof script actually reproduced the issue
const confCell = x => { const d=el('div',{class:'sevcell'}); d.append(CONFL[x.confidence]||x.confidence);
  if (demonstrated(x)){ const by=x.demonstrated_by.filter(i=>i!==x.id); d.append(el('span',{class:'tag demo',title:'A proof script reproduced the issue against the code'+(by.length?` (through ${by.join(', ')})`:'')+'.'},'demonstrated')); }
  else if ((x.partial_by||[]).length) d.append(el('span',{class:'tag',title:`A proof script ran (${x.partial_by.join(', ')}), but it does not show the complete attack.`},'partly demonstrated'));
  return d; };
const chipCell = x => { const d=el('div',{class:'sevcell'}); d.append(sevChip(x.severity)); if (x.possible_fp) d.append(el('span',{class:'tag fp',title:'The assessment found reasons to doubt this finding: check it before acting on it.'},'possible false positive')); return d; };
const titleCell = x => { const s=el('span'); s.append(x.title); return s; };

function codeTable(root, list, withRepo){
  const cols=[...(withRepo?[{k:'repo',l:'Repository'}]:[]), {k:'id',l:'ID',mono:true}, {k:'severity',l:'Severity',render:chipCell}, {k:'title',l:'Finding',render:titleCell}, {k:'category',l:'Category'},
    {k:'confidence',l:'Confidence',render:confCell}, {k:'location',l:'Location',mono:true}];
  const widths = withRepo ? ['10%','7%','10%','28%','11%','12%','22%'] : ['7%','11%','33%','12%','12%','25%'];
  table(root, list, cols, widths,
    [['Severity','severity',SEV.map(s=>({v:s,l:SEVL[s]}))], ['Confidence','confidence',CONF.map(k=>({v:k,l:CONFL[k]}))], ['Category','category',[...new Set(list.map(x=>x.category))].sort().map(k=>({v:k,l:k}))]],
    ['id','title','location','cwe','category','repo'], 'Search title, file, CWE…');
}
function depTable(root, list, withRepo){
  const cols=[...(withRepo?[{k:'repo',l:'Repository'}]:[]), {k:'id',l:'ID',mono:true}, {k:'severity',l:'Severity',render:chipCell}, {k:'title',l:'Vulnerability'}, {k:'package',l:'Package',mono:true},
    {k:'fixed_version',l:'Fixed in',mono:true}, {k:'cves',l:'CVE',mono:true}];
  const widths = withRepo ? ['11%','10%','9%','28%','16%','10%','16%'] : ['11%','9%','34%','18%','10%','18%'];
  table(root, list, cols, widths, [['Severity','severity',SEV.map(s=>({v:s,l:SEVL[s]}))]], ['id','title','package','cves','repo'], 'Search package, CVE…');
}

// ---------- pop-ups: how it can be exploited / how it was demonstrated / remediation ----------
let dlg;
function factsList(rows){ const dl=el('dl',{class:'det'}); rows.forEach(([k,v,mono,steps])=>{ if(!v || (Array.isArray(v)&&!v.length)) return; dl.append(el('dt',{},k)); const dd=el('dd',mono?{class:'mono'}:{});
  if (Array.isArray(v)&&v.length>1){ const l=el(steps?'ol':'ul',{class:'items'}); v.forEach(i=>l.append(el('li',{},String(i)))); dd.append(l); } else dd.textContent=Array.isArray(v)?String(v[0]):String(v); dl.append(dd); }); return dl; }
function popup(x, part){
  if (!dlg){
    dlg=el('dialog',{class:'writeup','aria-labelledby':'wu-title'});
    dlg.addEventListener('click', e=>{ if (e.target===dlg) dlg.close(); });  // click on the backdrop
    document.querySelector('.viz-root').appendChild(dlg);
  }
  const titles={exploit:'How it can be exploited', proof: demonstrated(x)?'How it was demonstrated':'How it was checked', remed:'Remediation notes'};
  const head=el('div',{class:'wu-head'}), close=el('button',{class:'btn',type:'button','aria-label':'Close'},'Close');
  close.addEventListener('click',()=>dlg.close());
  const h=el('div',{}); h.append(el('div',{class:'note'},`${x.id} · ${x.title}`), el('h3',{id:'wu-title'},titles[part]));
  head.append(h, close);
  const meta=el('div',{class:'wu-meta'}); meta.append(sevChip(x.severity), el('span',{},`Confidence: ${CONFL[x.confidence]||x.confidence}`));
  const pr=PROOF[x.prover];
  if (part==='proof' && x.source==='code') meta.append(el('span',{class: demonstrated(x)?'wu-ok':'wu-warn'}, demonstrated(x)
      ? `Demonstrated: a proof script reproduced the issue${x.demonstrated_by.some(i=>i!==x.id)?` (${x.demonstrated_by.join(', ')})`:''}.`
      : x.prover==='partial' ? 'Partly demonstrated: a proof script ran, but it does not show the complete attack.'
      : `${pr?pr[0]:'Not demonstrated'}: the evidence below comes from reading the code; the vulnerable code was not executed.`));
  const body=el('div',{class:'md wu-body'});
  // structured facts first (short), then Vigilo's own text for this part (markdown rendered with raw HTML disabled)
  // Vigilo's text already covers entry point, data flow, steps and proof summary: the
  // structured fields are only shown when there is no text for this part
  const own=!!x[part+'_html'];
  const facts = part==='exploit' ? (own ? [] : [['Entry point',x.entry_point],['Data flow',x.source_sink,true],['Attack steps',x.attack_path,false,true],['Preconditions',x.preconditions]])
              : part==='proof' ? [['Proof input',x.witness,true],['Proof script',x.proof_script&&PATHS.proof+x.proof_script,true]].concat(own ? [] : [['Summary',x.prover_summary],['Evidence',x.evidence,true],['Possible legitimate reason',x.legit]])
              : [['Proposed fix',fixText(x)]];
  body.append(factsList(facts));
  const html=x[part+'_html']; if (html){ const d=el('div'); d.innerHTML=html; body.append(el('div',{class:'note wu-src'},'Written by Vigilo during the assessment:'), d); }
  dlg.replaceChildren(head, meta, body);
  dlg.showModal(); dlg.scrollTop=0;
}
function popupButtons(x){
  const bar=el('div',{class:'wu-bar'});
  const has={exploit: x.exploit_html||x.attack_path&&x.attack_path.length||x.source_sink,
             proof: x.proof_html||x.witness||x.prover_summary||x.proof_script||x.evidence,
             remed: x.remed_html};
  const label={exploit:'How it can be exploited', proof: demonstrated(x)?'How it was demonstrated':'How it was checked', remed:'Remediation notes'};
  for (const k of ['exploit','proof','remed']) if (has[k]){ const b=el('button',{class:'btn wu-open',type:'button'},label[k]+' ›'); b.addEventListener('click',ev=>{ ev.stopPropagation(); popup(x,k); }); bar.append(b); }
  return bar;
}

function detail(x){
  const dl=el('dl',{class:'det'});
  // lists (attack steps, preconditions) render as real lists, never as JSON
  const add=(k,v,mono,steps)=>{ if(!v || (Array.isArray(v) && !v.length)) return; dl.append(el('dt',{},k)); const dd=el('dd',mono?{class:'mono'}:{});
    if (Array.isArray(v) && v.length>1){ const l=el(steps?'ol':'ul',{class:'items'}); v.forEach(i=>l.append(el('li',{},typeof i==='string'?i:JSON.stringify(i)))); dd.append(l); }
    else if (Array.isArray(v)) dd.textContent = typeof v[0]==='string'? v[0] : JSON.stringify(v[0]);
    else dd.textContent = typeof v==='string'? v : JSON.stringify(v, null, 1);
    dl.append(dd); };
  if (x.source==='dependency'){
    add('Vulnerability', x.description); add('Package', x.package, true); add('Fixed in', x.fixed_version, true); add('CVE', x.cves, true); add('Declared in', x.manifest, true);
    add('Severity for this project', SEVL[x.severity]); add('Why this rating', x.rationale); add('Reachability', x.reachability);
    const box=el('div');
    box.appendChild(popupButtons(x));
    box.appendChild(dl); return box;
  }
  add('What is wrong', x.description);
  if ((x.combines||[]).length){ dl.append(el('dt',{},'Combines')); const dd=el('dd'); x.combines.forEach((id,k)=>{ if(k) dd.append(' + '); dd.append(findingLink(id)); }); dl.append(dd); } add('Where', x.location, true);
  const cw=cweNode(x.cwe); if (cw){ dl.append(el('dt',{},'Weakness (CWE)')); const dd=el('dd'); dd.append(cw); dl.append(dd); }
  if ((x.members||[]).length){
    dl.append(el('dt',{},'Also tracked as')); const dd=el('dd'); const ul=el('ul',{class:'items members'});
    x.members.forEach(m=>{ const li=el('li'); li.append(el('span',{class:'mono'},m.id), ' ', m.title);
      const bits=[m.location, PROOF[m.prover]&&PROOF[m.prover][0], m.proof_script&&PATHS.proof+m.proof_script].filter(Boolean);
      if (bits.length) li.append(el('div',{class:'note mono'},bits.join(' · '))); ul.append(li); });
    dd.append(ul); dl.append(dd);
  }
  add('Rating', `${SEVL[x.severity]} · ${CONFL[x.confidence]||x.confidence}`); add('Only if', x.conditional_on);
  add('Why this rating', x.rationale); add('Note', x.framing_correction);
  const pr = PROOF[x.prover], via=(x.demonstrated_by||[]).filter(i=>i!==x.id);
  add('Proof', via.length && x.prover!=='confirmed' ? `Demonstrated through ${via.join(', ')} (grouped with this finding); ${x.id} itself: ${pr?pr[0].toLowerCase():'no proof'}` : pr && pr[0]); add('Proof script', x.proof_script && PATHS.proof + x.proof_script, true);
  add('Proposed fix', fixText(x));
  const box=el('div');
  box.appendChild(popupButtons(x));
  box.appendChild(dl);
  for (const p of x.patches||[]){ const det=el('details'); det.append(el('summary',{},`Proposed patch ${PATHS.patches}${p.name} — review before applying`), el('pre',{class:'diff'},p.diff)); box.appendChild(det); }
  return box;
}

function renderOverview(D){
  const root=document.getElementById('app'); const all=D.repos.flatMap(r=>r.findings.filter(isReported).map(f=>({...f, repo:r.name}))), code=all.filter(f=>f.source==='code'), dep=all.filter(f=>f.source==='dependency');
  tiles(root,[
    {k:'Repositories assessed', v:D.repos.length},
    {k:'Issues in the code', v:code.length, n:`${code.filter(f=>f.confidence==='confirmed').length} confirmed`},
    {k:'Critical or high in the code', v:code.filter(f=>f.severity==='critical'||f.severity==='high').length, n:'issues in the applications\' own code rated critical or high'},
    {k:'Dependency issues', v:dep.length, n:`${dep.filter(f=>f.severity==='critical'||f.severity==='high').length} critical or high`},
  ]);
  guide(root, true);
  root.append(el('h2',{},'Repositories'));
  const t=el('table'); const h=el('tr'); ['Repository','Issues in the code','Critical or high (code)','Confirmed (code)','Dependency issues','Proposed patches','Fix verified / incomplete / not verified'].forEach(x=>h.append(el('th',{},x))); const th=el('thead'); th.append(h); t.append(th);
  const tb=el('tbody'); t.append(tb);
  for (const r of D.repos){ const cd=r.findings.filter(f=>f.source==='code'&&isReported(f)), dp=r.findings.filter(f=>f.source==='dependency'&&isReported(f)); const v=r.fix_verification||{}; const tr=el('tr'); const a=el('a',{href:r.key+'.html'},r.name); const td=el('td'); td.append(a);
    tr.append(td, el('td',{},String(cd.length)), el('td',{},String(cd.filter(f=>f.severity==='critical'||f.severity==='high').length)), el('td',{},String(cd.filter(demonstrated).length)), el('td',{},String(dp.length)), el('td',{},String(r.fix_branches)), el('td',{},`${v.pass||0} / ${v.fail||0} / ${v.not_tested||0}`)); tb.append(tr); }
  root.append(t);
  root.append(el('h2',{},'Issues in the code'), el('p',{class:'lead'},'Weaknesses found in the applications\' own source code.'));
  let c=el('div',{class:'card'}); c.append(el('h3',{},'By severity, per repository'), el('div',{class:'desc'},'How serious the issues are'));
  root.appendChild(c); drawChart(c, b=>{ const segs=sevSegs(); legend(b, segs);
  stackedBars(b, D.repos.map(r=>({label:r.name, values:SEV.map(s=>count(r.findings.filter(f=>f.source==='code'&&isReported(f)),'severity',s))})), segs, {label:'Code issues by severity per repository'}); });
  c=el('div',{class:'card'}); c.style.marginTop='16px'; c.append(el('h3',{},'By confidence, per repository'), el('div',{class:'desc'},'How certain the findings are'));
  root.appendChild(c); drawChart(c, b=>{ const csegs=CONF.map((k,i)=>({name:CONFL[k], color:css('--ord-'+(i+1)), ink: i>=3?'#0b0b0b':'#ffffff'})); legend(b, csegs);
  stackedBars(b, D.repos.map(r=>({label:r.name, values:CONF.map(k=>count(r.findings.filter(f=>f.source==='code'&&isReported(f)),'confidence',k))})), csegs, {label:'Code issues by confidence per repository'}); });
  root.append(el('p',{class:'note'},FIXNOTE));
  codeTable(root, code, true);
  root.append(el('h2',{},'Dependency (supply-chain) issues'), el('p',{class:'lead'},DEPINTRO));
  depTable(root, dep, true);
}

const redraw=()=>CHARTS.forEach(run=>run());
document.getElementById('theme').addEventListener('click',()=>{ const r=document.documentElement; const dark = r.dataset.theme ? r.dataset.theme==='dark' : matchMedia('(prefers-color-scheme: dark)').matches; r.dataset.theme = dark?'light':'dark'; redraw(); });
let rz; addEventListener('resize',()=>{ clearTimeout(rz); rz=setTimeout(redraw,200); });
DATA.repos ? renderOverview(DATA) : renderRepo(DATA);
