'use strict';
/* Lightweight DOM event harness. Executes the shipped inline scripts from the actual HTML.
   NOT a graphical browser and does not claim Safari compatibility. Browser binary unavailable in this environment. */
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const L=require('./curriculum.json'),A=require('./assessments.json'),{correctSims,incorrectSims}=require('./test_engine.js');
const html=fs.readFileSync('SOC_Sentinel_45_Day_Console.html','utf8');
const scripts=Array.from(html.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/gi));
const markup=html.replace(/<script[^>]*>[\s\S]*?<\/script>/gi,'');
const VOID=new Set(['AREA','BASE','BR','COL','EMBED','HR','IMG','INPUT','LINK','META','PARAM','SOURCE','TRACK','WBR']);
function decode(s){return String(s).replace(/&#(\d+);/g,(_,n)=>String.fromCharCode(+n)).replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&');}
class Text{constructor(t,parent){this.t=t;this.parentNode=parent;}get textContent(){return this.t;}}
class Element{
  constructor(tag,attrs={},doc){this.tagName=tag.toUpperCase();this.attrs=attrs;this.doc=doc;this.childNodes=[];this.parentNode=null;this._value=undefined;this.checked=Object.hasOwn(attrs,'checked');this.disabled=Object.hasOwn(attrs,'disabled');this.className=attrs.class||'';this._inner='';}
  get id(){return this.attrs.id||'';}get value(){if(this._value!==undefined)return this._value;if(this.tagName==='SELECT'){const options=this.querySelectorAll('option');const s=options.find(x=>Object.hasOwn(x.attrs,'selected'))||options[0];return s?s.value:'';}return this.attrs.value!=null?this.attrs.value:(this.tagName==='TEXTAREA'||this.tagName==='OPTION'?this.textContent:'');}set value(v){this._value=String(v);}get textContent(){return this.childNodes.map(n=>n.textContent).join('');}set textContent(v){this._inner='';this.childNodes=[new Text(String(v),this)];}
  get innerHTML(){return this._inner;}set innerHTML(v){this._inner=String(v);this.childNodes=[];parse(String(v),this,this.doc);if(this.tagName==='SELECT'){this._value=undefined;}}
  getAttribute(k){return Object.hasOwn(this.attrs,k)?this.attrs[k]:null;}setAttribute(k,v){this.attrs[k]=String(v);}removeAttribute(k){delete this.attrs[k];}
  appendChild(n){n.parentNode=this;this.childNodes.push(n);return n;}removeChild(n){this.childNodes=this.childNodes.filter(c=>c!==n);n.parentNode=null;return n;}
  querySelectorAll(sel){const out=[];const walk=e=>{for(const ch of e.childNodes){if(ch instanceof Element){if(match(ch,sel))out.push(ch);walk(ch);}}};walk(this);return out;}querySelector(sel){return this.querySelectorAll(sel)[0]||null;}
  focus(){this.doc.activeElement=this;}select(){}setSelectionRange(){}click(){this.doc.fire('click',this);}
}
function match(el,sel){const tag=/^[a-zA-Z][\w-]*/.exec(sel);if(tag&&el.tagName!==tag[0].toUpperCase())return false;const id=/#([\w-]+)/.exec(sel);if(id&&el.id!==id[1])return false;for(const m of sel.matchAll(/\[([\w-]+)(?:="([^"]*)")?\]/g)){const v=el.getAttribute(m[1]);if(v==null||m[2]!==undefined&&v!==m[2])return false;}return true;}
function parse(s,parent,doc){let stack=[parent],last=0;const re=/<\/?[A-Za-z][^>]*>|<!--[\s\S]*?-->|<!doctype[^>]*>/gi;let m;while((m=re.exec(s))){let before=s.slice(last,m.index);if(before)stack[stack.length-1].appendChild(new Text(decode(before),stack[stack.length-1]));last=re.lastIndex;const tok=m[0];if(/^<!/.test(tok))continue;const close=/^<\//.test(tok);const mt=/^<\/?([a-z][\w-]*)/i.exec(tok),tag=mt[1].toUpperCase();if(close){for(let i=stack.length-1;i>0;i--){if(stack[i].tagName===tag){stack.length=i;break;}}continue;}const attrText=tok.slice(mt[0].length,-1);const attrs={};for(const a of attrText.matchAll(/([\w-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)){attrs[a[1]]=decode(a[2]??a[3]??a[4]??'');}const node=new Element(tag,attrs,doc);stack[stack.length-1].appendChild(node);if(!VOID.has(tag)&&!tok.endsWith('/>'))stack.push(node);}if(last<s.length)stack[stack.length-1].appendChild(new Text(decode(s.slice(last)),stack[stack.length-1]));}
function setup(store={},opts={}){
  const events={},doc={body:null,activeElement:null,addEventListener(k,fn){(events[k]||(events[k]=[])).push(fn);},getElementById(id){return this.body.querySelector('#'+id);},querySelectorAll(s){return this.body.querySelectorAll(s);},createElement(t){return new Element(t,{},this);},fire(type,target,extra={}){for(const f of events[type]||[]){f({target,preventDefault(){},...extra});}}};
  doc.body=new Element('body',{},doc);parse(markup,doc.body,doc);
  for(const m of scripts){const id=/id="([^"]+)"/.exec(m[1]);if(id){const n=new Element('script',{id:id[1]},doc);n.textContent=m[2];doc.body.appendChild(n);}}
  let time=opts.time||1735000000000,timers={},timerId=0,alerts=[];
  class FakeDate extends Date{static now(){return time;}}
  const context={window:null,document:doc,Date:FakeDate,console,JSON,Math,Object,Array,Number,String,RegExp,Error,Boolean,isFinite,parseInt,setInterval(fn){const id=++timerId;timers[id]=fn;return id;},clearInterval(id){delete timers[id];},setTimeout(fn){fn();},localStorage:{getItem(k){if(opts.noStorage)throw Error('disabled');return store[k]||null;},setItem(k,v){if(opts.noStorage)throw Error('disabled');store[k]=v;}},scrollTo(){},confirm(){return true;},alert(s){alerts.push(s);},Blob:global.Blob,URL:{createObjectURL(){return 'blob:synthetic'},revokeObjectURL(){}}};context.window=context;
  vm.createContext(context);for(const s of scripts){if(!/type="application\/json"/.test(s[1]))vm.runInContext(s[2],context);}
  function el(id){const x=doc.getElementById(id);assert.ok(x,`Missing #${id}`);return x;}function select(s){const x=doc.body.querySelector(s);assert.ok(x,`Missing ${s}`);return x;}function click(action,attrs={}){let selector='button[data-action="'+action+'"]';for(const [k,v] of Object.entries(attrs))selector+='[data-'+k+'="'+v+'"]';const n=select(selector);assert.ok(!n.disabled,selector+' disabled');doc.fire('click',n);}
  function nav(name){doc.fire('click',el('nav-'+name));}
  function set(id,val,type='change'){const n=el(id);n.value=val;doc.fire(type,n);}
  function choose(selector){const n=select(selector);if(n.tagName==='INPUT'){if(n.getAttribute('type')==='radio'){const name=n.getAttribute('name');for(const same of doc.body.querySelectorAll('input[name="'+name+'"]'))same.checked=false;}n.checked=true;}doc.fire('change',n);}
  function state(){return JSON.parse(store['soc-sentinel-v1']);}
  return {context,doc,el,select,click,nav,set,choose,state,advance(ms){time+=ms;for(const f of Object.values(timers))f();},main(){return el('main').textContent;},store,alerts};
}
let checks=0;const check=(v,msg)=>{assert.ok(v,msg);checks++;};const equal=(a,b,msg)=>{assert.deepStrictEqual(a,b,msg);checks++;};
const u=setup();check(u.main().includes('Practice like an L1 analyst'));check(u.main().includes('SIMULATION ALERT'));check(u.main().includes('45 labs open'));check(u.main().includes('Evidence pulse'));u.click('open-day',{day:2});check(u.main().includes('Windows authentication'));check(u.main().includes('SIM-002 / CASE OPEN'));u.nav('dashboard');check(u.main().includes('Training event queue is active'));u.nav('course');equal(u.doc.querySelectorAll('button[data-action="open-day"]').length,45);u.click('filter-phase',{phase:15});equal(u.doc.querySelectorAll('button[data-action="open-day"]').length,7);u.click('filter-phase',{phase:'all'});u.set('course-find','Day 45','input');u.click('find-course');equal(u.doc.querySelectorAll('button[data-action="open-day"]').length,1);u.click('open-day',{day:45});check(u.main().includes('Final independent incident'));u.nav('course');u.set('course-find','','input');u.click('find-course');u.click('open-day',{day:1});
function d(n){return u.state().days[String(n)];}
function readQuery(l,mode){if(u.el('query-mode').value!==mode)u.set('query-mode',mode);Object.entries(l.search.where).forEach(([field,value],i)=>{u.set('field'+i,field);u.set('value'+i,value);});u.set('group-field',l.search.group);u.click('build-query');check(u.el('query-input').value.length>0);u.click('run-query');check(u.el('query-feedback').className.includes('success'),`day ${l.day} search failure: ${u.el('query-feedback').textContent}`);check(u.el('query-result').textContent.includes(l.search.expected.length+' matching records'));}
function pick(id){u.choose('input[data-evidence="'+id+'"]');}
function choice(k,n){u.choose('input[data-choice="'+k+'"][value="'+n+'"]');u.click('check-choice',{key:k});}
for(const l of L){
  check(u.main().includes(l.title),`Day ${l.day} loaded`);
  equal(u.doc.querySelectorAll('input[data-evidence]').length,l.rows.length);
  if(l.day===1){u.set('query-input','DELETE FROM events','input');u.click('run-query');check(u.el('query-feedback').className.includes('error'));check(!d(1).queryPassed);pick('E01');u.click('check-evidence');check(!d(1).evidencePassed);u.click('clear-evidence');choice('config',(l.config.answer+1)%3);check(!d(1).configChoicePassed);u.click('complete-ticket');check(!d(1).ticketComplete);}
  u.click('show-map');check(u.el('case-map').textContent.length>5);
  const mode=l.day===44?'spl':l.tool==='Splunk SPL simulator'?'spl':l.tool==='QRadar AQL simulator'?'aql':l.tool==='Wireshark'?'wireshark':'filter';
  readQuery(l,mode);
  if(l.day===44){check(!d(l.day).queryPassed,'Dual mode must wait for both');readQuery(l,'aql');}check(d(l.day).queryPassed);
  l.evidence.ids.forEach(pick);u.click('check-evidence');check(d(l.day).evidencePassed);
  choice('config',l.config.answer);check(d(l.day).configChoicePassed);
  if(correctSims[l.day]){check(!d(l.day).configPassed);for(const [k,v] of Object.entries(incorrectSims[l.day]))u.set('sim-'+k,v);u.click('simulate-config');check(!d(l.day).simPassed);for(const [k,v] of Object.entries(correctSims[l.day]))u.set('sim-'+k,v);u.click('simulate-config');check(d(l.day).simPassed,`day ${l.day} sim failed: ${u.el('sim-feedback').textContent}`);}
  check(d(l.day).configPassed);
  l.quiz.forEach((q,i)=>{choice('quiz'+i,q.answer);check(d(l.day).quizPassed[i]);});
  const fields={title:l.title,severity:'Medium',asset:'LAB synthetic entity',time:'Displayed lab time range',evidence:l.evidence.ids.join(' ')+' synthetic evidence',facts:'Observed evidence separated from analytical conclusions.',unknowns:'Additional validation is required for the impact.',action:'Escalate through approved response workflow.'};
  for(const [k,v] of Object.entries(fields))u.set('ticket-'+k,v,k==='severity'?'change':'input');
  u.el('ticket-review').checked=true;u.click('complete-ticket');check(d(l.day).ticketComplete);
  u.click('preview-ticket');check(u.el('ticket-export').value.includes('SIMULATED TRAINING INCIDENT'));
  for(let i=0;i<2;i++){u.set('interview-note-'+i,'My independently composed practice response.','input');const reviewButton=u.select('button[data-action="review-interview"][data-index="'+i+'"]');check(reviewButton.disabled);u.click('reveal-interview',{index:i});check(u.el('interview-answer-'+i).textContent.includes(l.interviews[i].model));u.click('review-interview',{index:i});check(d(l.day).interviewDone[i]);}
  check(u.el('completion-title').textContent==='Lab completed',`day ${l.day} completion`);check(u.el('completion-status').textContent.includes('8/8'));
  if(l.day<45)u.click('open-day',{day:l.day+1});
}
u.nav('dashboard');check(u.main().includes('0 labs open'));check(u.main().includes('REVIEW'));check(u.main().includes('45 / 45'));check(u.main().includes('360 / 360'));
u.nav('review');u.click('export-progress');const backup=u.el('export-text').value;equal(JSON.parse(backup).lastDay,45);u.click('export-portfolio');check(u.el('export-text').value.includes('Day 45'));check(u.el('export-text').value.includes('Day 1'));
// Reload from actual local storage payload and check all earned checkpoints survive.
const reloaded=setup(u.store);check(reloaded.main().includes('45 / 45'));reloaded.nav('review');reloaded.set('import-text','not json','input');reloaded.click('import-progress');check(reloaded.el('import-feedback').textContent.includes('not restored'));const imported=JSON.parse(backup);imported.days['1'].ticket.title='<img src=x onerror=alert(1)>';reloaded.set('import-text',JSON.stringify(imported),'input');reloaded.click('import-progress');check(reloaded.el('import-feedback').textContent.includes('restored'));reloaded.click('open-day',{day:1});equal(reloaded.el('ticket-title').value,'<img src=x onerror=alert(1)>');equal(reloaded.doc.querySelectorAll('img').length,0,'Imported text never became an executable image element');
// Editing the ticket and interview resets their self-reviewed checkpoints.
reloaded.set('ticket-facts','Revised facts with explicit new context.','input');check(!reloaded.state().days['1'].ticketComplete);reloaded.set('interview-note-0','Revised response','input');check(!reloaded.state().days['1'].interviewDone[0]);
// Three assessment flows, including saved draft/resume, expiry and explicit result review.
u.nav('assessment');for(const a of A){u.click('start-test',{test:a.id});check(u.main().includes(a.title));check(!u.main().includes('Reference:'));for(let i=0;i<a.questions.length;i++){u.choose('input[data-test-choice="'+i+'"][value="'+a.questions[i].answer+'"]');if(i===2){u.nav('assessment');u.click('start-test',{test:a.id});check(u.el('test-answered').textContent.includes('3 /'));}}u.click('submit-test');check(u.main().includes('Assessment review'));equal(u.state().assessment[a.id].lastScore,8);equal(u.state().assessment[a.id].attempts,1);check(u.main().includes('Reference:'));u.nav('assessment');}
u.click('start-test',{test:'foundation'});u.choose('input[data-test-choice="0"][value="0"]');u.advance(16*60*1000);check(u.main().includes('Assessment review'));equal(u.state().assessment.foundation.lastScore,1);equal(u.state().assessment.foundation.best,8);equal(u.state().assessment.foundation.attempts,2);
const noStorage=setup({},{noStorage:true});check(noStorage.el('storage-notice').textContent.includes('unavailable'));noStorage.nav('course');check(noStorage.main().includes('45 hands-on labs'));
// Reset is explicit and preserves no old attempt state.
u.nav('review');u.click('reset-all');equal(u.state().days,{});equal(u.state().assessment,{});check(u.main().includes('0 / 45'));
console.log(`PASS: ${checks} UI event-harness assertions across 45 full lab completions, 10 config simulations, all assessment flows, timer expiry, search/evidence/quiz error paths, progress persistence, safe import/portfolio and reset. Not graphical-browser QA.`);
