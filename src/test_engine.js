'use strict';
// Unit tests for the exact shipped engine/data and configuration simulator.
const assert=require('assert'),fs=require('fs'),vm=require('vm');
const E=require('./engine.js').SentinelEngine,X=require('./simulation.js').SentinelSimulation,L=require('./curriculum.json'),A=require('./assessments.json');
let checks=0;
function check(cond,msg){assert.ok(cond,msg);checks++;}function equal(a,b,msg){assert.deepStrictEqual(a,b,msg);checks++;}function throws(fn,msg){assert.throws(fn,undefined,msg);checks++;}
const acornModule={exports:{}};vm.runInNewContext(process.binding('natives')['internal/deps/acorn/acorn/dist/acorn'],{module:acornModule,exports:acornModule.exports});
for(const f of ['engine.js','simulation.js','app.js']){acornModule.exports.parse(fs.readFileSync(f,'utf8'),{ecmaVersion:5});checks++;}
const correctSims={3:{gateway:'198.51.100.1'},4:{proto:'TCP',port:'443',dst:'198.51.100.80'},9:{threshold:'4',outcome:'failure'},10:{event:'signature_match',action:'alert'},11:{domain:'sync-alert.example',action:'block'},18:{outcome:'failure',threshold:'4'},20:{outcome:'failure',group:'host',chart:'bars'},27:{threshold:'7',exclude:'exclude approved group'},35:{phase:'Recovery',owner:'Owner'},40:{condition:'outcome == failure',key:'username'}};
const incorrectSims={3:{gateway:'192.0.2.1'},4:{proto:'TCP',port:'any',dst:'any'},9:{threshold:'1',outcome:'failure'},10:{event:'all',action:'block'},11:{domain:'all',action:'allow'},18:{outcome:'all',threshold:'1'},20:{outcome:'all',group:'account',chart:'single_total'},27:{threshold:'1',exclude:'include'},35:{phase:'Lessons',owner:'Lead'},40:{condition:'all rows',key:'src'}};
let queryRuns=0;
equal(L.length,45,'all days');equal(A.length,3);equal(new Set(L.map(l=>l.title)).size,45);equal(L.reduce((n,l)=>n+l.quiz.length,0),90);equal(L.reduce((n,l)=>n+l.interviews.length,0),90);equal(L.reduce((n,l)=>n+l.rows.length,0),310);equal(A.reduce((n,a)=>n+a.questions.length,0),24);
for(const l of L){
  check(l.rows.length>=5&&l.rows.every(r=>r.id&&l.cols.every(c=>Object.hasOwn(r,c))),`day ${l.day} valid records`);
  equal(new Set(l.rows.map(r=>r.id)).size,l.rows.length);
  equal(l.quiz.length,2);equal(l.interviews.length,2);check(l.ticket.length>20);check(l.evidence.why.length>20);
  check(l.evidence.ids.every(id=>l.rows.some(r=>r.id===id)));equal(new Set(l.evidence.ids).size,l.evidence.ids.length);
  for(const q of [l.config,...l.quiz]){check(q.options.length===3&&q.answer>=0&&q.answer<3&&new Set(q.options).size===3,`day ${l.day} choices`);check(q.why.length>10);}
  const modes=l.day===44?['spl','aql']:l.tool==='Splunk SPL simulator'?['spl']:l.tool==='QRadar AQL simulator'?['aql']:l.tool==='Wireshark'?['wireshark']:['filter'];
  for(const mode of modes){const conditions=Object.entries(l.search.where).map(([field,value])=>({field,value}));const query=E.makeQuery(mode,conditions,l.search.group,l.cols),p=E.parseQuery(mode,query,l.cols),res=E.execute(p,l.rows);queryRuns++;
    check(E.judgeQuery(l,p,res).ok,`Day ${l.day} ${query}`);equal(res.rows.map(r=>r.id),l.search.expected);equal(Object.fromEntries(res.groups.map(g=>[g.key,g.count])),l.search.counts);
    // A valid expression with impossible values must not pass.
    const negative=conditions.map(c=>({...c,value:'no-match'}));const neg=E.makeQuery(mode,negative,l.search.group,l.cols),np=E.parseQuery(mode,neg,l.cols);check(!E.judgeQuery(l,np,E.execute(np,l.rows)).ok,`Day ${l.day} rejects wrong scope`);
  }
  check(!E.ticketValid({},l));const t={title:'Sample synthetic case',severity:'Medium',asset:'LAB training host',time:'09:00-09:15 lab time',evidence:l.rows[0].id+' on synthetic log',facts:'Observed facts are explicitly recorded from the sample.',unknowns:'Further scope needs validation.',action:'Escalate to authorized response team for verification.'};check(E.ticketValid(t,l));check(E.ticketText(l,t).includes('SIMULATED TRAINING INCIDENT'));
  const d=E.newDay();equal(E.scoreDay(d),0);check(!E.complete(d));d.queryPassed=d.evidencePassed=d.configPassed=d.ticketComplete=true;d.quizPassed=[true,true];d.interviewDone=[true,true];equal(E.scoreDay(d),8);check(E.complete(d));
  if(correctSims[l.day]){check(E.simulationNeeded(l.day));check(X.simulate(l.day,correctSims[l.day],l.rows).ok,`day ${l.day} correct sim`);check(!X.simulate(l.day,incorrectSims[l.day],l.rows).ok);throws(()=>X.simulate(l.day,{},l.rows));}else{check(!E.simulationNeeded(l.day));}
}
for(const q of A){equal(q.questions.length,8);equal(E.quizScore(q.questions,q.questions.map(x=>x.answer)),8);equal(E.quizScore(q.questions,[]),0);equal(E.quizScore(q.questions,q.questions.map(x=>(x.answer+1)%3)),0);}
// Explicit Wireshark decoded transport semantics, including TLS over TCP and DNS over UDP.
const pcap=L[4];equal(E.execute(E.parseQuery('wireshark','tcp.port == 443',pcap.cols),pcap.rows).rows.map(r=>r.id),['E03','E04','E05','E06']);equal(E.execute(E.parseQuery('wireshark','udp.port == 53',pcap.cols),pcap.rows).rows.map(r=>r.id),['E01','E02']);equal(E.execute(E.parseQuery('wireshark','tcp',pcap.cols),pcap.rows).rows.map(r=>r.id),['E03','E04','E05','E06','E07','E08']);equal(E.execute(E.parseQuery('wireshark','ip.src == 192.0.2.5 && dns',pcap.cols),pcap.rows).rows.map(r=>r.id),['E01']);
// Reject malformed, destructive, unknown and injected inputs instead of interpreting them.
for(const [m,s] of [['spl','result=failure | delete'],['spl','result=failure; rm -rf /'],['spl','result=failure | stats count by __proto__'],['spl','unknown=x'],['spl','result=failure result=success'],['spl','search result=failure AND'],['aql','DELETE FROM events'],['aql','SELECT * FROM events; DELETE FROM events'],['aql','SELECT * FROM events WHERE outcome = failure OR 1=1'],['aql','SELECT constructor, COUNT(*) FROM events GROUP BY constructor'],['filter','result=failure AND'],['filter','result=failure | run()'],['filter','__proto__=x'],['wireshark','exec("test")'],['wireshark','dns &&']]){throws(()=>E.parseQuery(m,s,['src','result','outcome','proto','time']),`${m}: ${s}`);}
// Storage normalization and dual mode requirements.
throws(()=>E.sanitize(null,L,A));throws(()=>E.sanitize({version:2,days:{}},L,A));const state=E.fresh();state.lastDay=999;state.days['44']=E.newDay();state.days['44'].queryPassed=true;state.days['44'].queryModes.spl=true;state.days['44'].ticketComplete=true;let norm=E.sanitize(state,L,A);equal(norm.lastDay,1);check(!norm.days['44'].queryPassed);check(!norm.days['44'].ticketComplete);state.days['44'].queryModes.aql=true;norm=E.sanitize(state,L,A);check(norm.days['44'].queryPassed);
state.days['3']=E.newDay();state.days['3'].configChoicePassed=true;norm=E.sanitize(state,L,A);check(!norm.days['3'].configPassed);state.days['3'].simPassed=true;norm=E.sanitize(state,L,A);check(norm.days['3'].configPassed);
state.days['4']=E.newDay();state.days['4'].selected=['E01','E01','E999',null];state.days['4'].ticket.title='<img src=x onerror=alert(1)>';norm=E.sanitize(state,L,A);equal(norm.days['4'].selected,['E01']);equal(norm.days['4'].ticket.title,'<img src=x onerror=alert(1)>');
state.assessmentDraft={id:'foundation',started:Date.now()-1000,answers:[0,1,2,3,-1]};norm=E.sanitize(state,L,A);equal(norm.assessmentDraft.answers,[0,1,2,-1,-1,-1,-1,-1]);
console.log(`PASS: ${checks} assertion groups; ${queryRuns} expected searches, 46 mismatched-scope checks, 10 good/bad configuration pairs, 3 assessment keys; all runtime scripts parse as ES5.`);
module.exports={correctSims,incorrectSims};
