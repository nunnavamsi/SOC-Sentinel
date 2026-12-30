/* SOC Sentinel offline training engine. ES5 syntax; no network, eval, dynamic code, or real SIEM connection. */
(function(root){'use strict';
var O=Object.prototype, FIELD=/^[A-Za-z][A-Za-z0-9_]*$/;
function own(o,k){return O.hasOwnProperty.call(o,k);}
function copy(o){return JSON.parse(JSON.stringify(o));}
function trim(s){return String(s==null?'':s).replace(/^\s+|\s+$/g,'');}
function contains(a,k){return a.indexOf(k)!==-1;}
function keys(o){return Object.keys(o);}
function sameSet(a,b){if(a.length!==b.length){return false;}var c=a.slice().sort(),d=b.slice().sort();return c.every(function(x,i){return x===d[i];});}
function eq(a,b){return String(a).toLowerCase()===String(b).toLowerCase();}
function safeField(f,cols){if(!FIELD.test(f)||!contains(cols,f)){throw Error('Unknown field: '+f+'. Use a column name in this dataset.');}return f;}
function quoted(v,q){v=String(v);if(v.indexOf(q)!==-1||/[\r\n\\]/.test(v)){throw Error('This simulator does not accept quote escapes or multiline values.');}return q+v+q;}
function parsePairs(s,cols,allowSpaces){
  var raw=trim(s),out=[],seen=Object.create(null),m,f,val;
  if(!raw||raw==='*'){return out;}
  while(raw){
    m=/^([A-Za-z][A-Za-z0-9_]*)\s*=\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s'";|]+))(?=\s|$)/.exec(raw);
    if(!m){throw Error('Expected a field=value condition. Only exact equality is supported.');}
    f=safeField(m[1],cols); val=m[2]!=null?m[2]:m[3]!=null?m[3]:m[4];
    if(own(seen,f)){throw Error('Use each field once in this simulator.');}
    if(!val){throw Error('Choose a nonempty value for '+f+'.');}
    seen[f]=true;out.push({field:f,value:val});raw=trim(raw.slice(m[0].length));
    if(!raw){break;}
    if(/^AND\s+/i.test(raw)){raw=trim(raw.replace(/^AND\s+/i,''));if(!raw){throw Error('A condition must follow AND.');}}
    else if(!allowSpaces){throw Error('Use AND between conditions.');}
  }
  return out;
}
function parseQuery(mode,query,cols){
  var s=trim(query),where=[],group='',parts,m,base,tail,raw,proto,port,f,v;
  if(!s){throw Error('Enter or build a query.');} if(s.length>700||/[\r\n]/.test(s)){throw Error('Use a single read-only query, under 700 characters.');}
  if(mode==='aql'){
    s=s.replace(/;\s*$/,'');
    m=/^SELECT\s+(.+?)\s+FROM\s+events(?:\s+WHERE\s+(.+?))?(?:\s+GROUP\s+BY\s+([A-Za-z][A-Za-z0-9_]*))?(?:\s+ORDER\s+BY\s+COUNT\s*\(\s*\*\s*\)\s+DESC)?$/i.exec(s);
    if(!m){throw Error('Only SELECT * FROM events [WHERE ...] and SELECT field, COUNT(*) FROM events ... GROUP BY field are supported.');}
    base=trim(m[1]);if(m[3]){group=safeField(m[3],cols);tail=new RegExp('^'+group+'\\s*,\\s*COUNT\\s*\\(\\s*\\*\\s*\\)$','i');if(!tail.test(base)){throw Error('Select the grouping field and COUNT(*).');}}
    else if(base!=='*'){throw Error('Use SELECT * for raw records, or the supported grouped COUNT(*) query.');}
    where=parsePairs(m[2]||'',cols,false);
  } else if(mode==='spl'||mode==='filter'){
    parts=s.split('|');if(parts.length>2){throw Error('Only one count aggregation is supported.');}
    base=trim(parts[0]);if(mode==='spl'){base=base.replace(/^search\s+/i,'');}
    where=parsePairs(base,cols,mode==='spl');
    if(parts.length===2){tail=trim(parts[1]);if(mode==='spl'){
        m=/^stats\s+count\s+by\s+([A-Za-z][A-Za-z0-9_]*)$/i.exec(tail);if(m){group=safeField(m[1],cols);}
        else if(/^timechart\s+span\s*=\s*1m\s+count$/i.test(tail)){safeField('time',cols);group='minute';}
        else{throw Error('Aggregation supports stats count by field or timechart span=1m count.');}
      }else{m=/^count\s+by\s+([A-Za-z][A-Za-z0-9_]*)$/i.exec(tail);if(!m){throw Error('Use COUNT BY field for grouped output.');}group=m[1]==='minute'?'minute':safeField(m[1],cols);}}
  } else if(mode==='wireshark'){
    raw=s.split(/\s*(?:&&|\band\b)\s*/i);if(!raw.length){throw Error('Enter a display filter.');}
    raw.forEach(function(term){term=trim(term);if(!term){throw Error('Missing display filter condition.');}if(/^(dns|tcp|tls|udp|http)$/i.test(term)){f=/^(tcp|udp)$/i.test(term)&&contains(cols,'transport')?'transport':safeField('proto',cols);v=term.toUpperCase();}
      else{m=/^(ip\.src|ip\.dst|tcp\.port|udp\.port|proto|transport|src|dst|port|flag|detail)\s*==\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s;|&]+))$/i.exec(term);if(!m){throw Error('Supported display filters: dns, tcp, tls, ip.src == address, ip.dst == address, tcp.port == number, udp.port == number, combined with &&.');}
        f=m[1].toLowerCase();v=m[2]!=null?m[2]:m[3]!=null?m[3]:m[4];
        if(f==='ip.src'){f='src';}else if(f==='ip.dst'){f='dst';}else if(f==='tcp.port'||f==='udp.port'){// Port matches decoded network port; transport protocol inferred from decoded record categories below.
          proto=f==='tcp.port'?'TCP':'UDP';f='port';
          // Our DNS capture may include UDP or TCP DNS, but decoded proto alone is insufficient. Limit TCP-port matches to TCP/TLS and UDP-port matches to explicitly UDP records.
          where.push({field:'$transport',value:proto});
        }
        safeField(f,cols);
      }where.push({field:f,value:v});});
  }else{throw Error('Unknown query mode.');}
  return {mode:mode,where:where,group:group};
}
function makeQuery(mode,conditions,group,cols){
  conditions.forEach(function(c){safeField(c.field,cols);});
  if(group&&group!=='minute'){safeField(group,cols);}
  if(mode==='spl'){return (conditions.length?'search '+conditions.map(function(c){return c.field+'='+quoted(c.value,'"');}).join(' '):'search *')+(group?(group==='minute'?' | timechart span=1m count':' | stats count by '+group):'');}
  if(mode==='aql'){if(group==='minute'){throw Error('Minute buckets are available in SPL or Guided mode only.');}return 'SELECT '+(group?group+', COUNT(*)':'*')+' FROM events'+(conditions.length?' WHERE '+conditions.map(function(c){return c.field+' = '+quoted(c.value,"'");}).join(' AND '):'')+(group?' GROUP BY '+group:'');}
  if(mode==='wireshark'){if(group){throw Error('Display filters return packets, not grouped counts.');}if(!conditions.length){throw Error('Choose a packet filter.');}return conditions.map(function(c){if(c.field==='proto'&&/^(DNS|TLS|HTTP)$/i.test(c.value)||c.field==='transport'&&/^(TCP|UDP)$/i.test(c.value)){return c.value.toLowerCase();}var f=c.field==='src'?'ip.src':c.field==='dst'?'ip.dst':c.field;return f+' == '+quoted(c.value,'"');}).join(' && ');}
  return (conditions.length?conditions.map(function(c){return c.field+'='+quoted(c.value,'"');}).join(' AND '):'*')+(group?' | COUNT BY '+group:'');
}
function execute(parsed,rows){
  var matched=rows.filter(function(r){return parsed.where.every(function(c){if(c.field==='$transport'){var transport=r.transport||(r.proto==='TLS'?'TCP':r.proto);return eq(transport,c.value);}return eq(r[c.field],c.value);});}),grouped=[],counts=Object.create(null);
  if(parsed.group){matched.forEach(function(r){var k=parsed.group==='minute'?String(r.time).slice(0,5):String(r[parsed.group]);counts[k]=(counts[k]||0)+1;});keys(counts).sort().forEach(function(k){grouped.push({key:k,count:counts[k]});});if(parsed.group!=='minute'){grouped.sort(function(a,b){return b.count-a.count||(a.key<b.key?-1:a.key>b.key?1:0);});}}
  return {rows:matched,groups:grouped,group:parsed.group};
}
function judgeQuery(lab,parsed,result){
  var target=lab.search,hasRequired=keys(target.where).every(function(k){return parsed.where.some(function(c){return c.field===k&&eq(c.value,target.where[k]);});});
  var groupOK=parsed.group===target.group,rowsOK=sameSet(result.rows.map(function(r){return r.id;}),target.expected);
  return {ok:hasRequired&&groupOK&&rowsOK,rowsOK:rowsOK,groupOK:groupOK,hasRequired:hasRequired};
}
function simulationNeeded(day){return [3,4,9,10,11,18,20,27,35,40].indexOf(day)!==-1;}
function newDay(){return {queryModes:{},queryPassed:false,evidencePassed:false,configPassed:false,configChoicePassed:false,simPassed:false,simValues:{},quizPassed:[false,false],selected:[],choices:{},attempts:{},ticket:{},ticketComplete:false,interviewNotes:['',''],interviewDone:[false,false]};}
function fresh(){return {version:1,lastDay:1,days:{},assessment:{},assessmentDraft:null,view:'dashboard'};}
function string(v,n){return typeof v==='string'?v.slice(0,n||2500):'';}
function bool(v){return v===true;}
function sanitizeDay(d,lab){var s=newDay();if(!d||typeof d!=='object'){return s;}
  ['queryPassed','evidencePassed','configChoicePassed','simPassed','ticketComplete'].forEach(function(k){s[k]=bool(d[k]);});
  s.configPassed=s.configChoicePassed&&(!simulationNeeded(lab.day)||s.simPassed);
  if(d.simValues&&typeof d.simValues==='object'){['gateway','proto','port','dst','threshold','outcome','event','action','domain','group','chart','exclude','phase','owner','condition','key'].forEach(function(k){if(own(d.simValues,k)){s.simValues[k]=string(d.simValues[k],80);}});}
  ['spl','aql','filter','wireshark'].forEach(function(k){if(d.queryModes&&d.queryModes[k]===true){s.queryModes[k]=true;}});
  if(lab.day===44){s.queryPassed=!!(s.queryModes.spl&&s.queryModes.aql);}else{s.queryPassed=!!(s.queryModes.spl||s.queryModes.aql||s.queryModes.filter||s.queryModes.wireshark);}
  if(Array.isArray(d.selected)){s.selected=d.selected.filter(function(id,i,a){return typeof id==='string'&&lab.rows.some(function(r){return r.id===id;})&&a.indexOf(id)===i;});}
  [0,1].forEach(function(i){s.quizPassed[i]=bool(d.quizPassed&&d.quizPassed[i]);s.interviewDone[i]=bool(d.interviewDone&&d.interviewDone[i]);s.interviewNotes[i]=string(d.interviewNotes&&d.interviewNotes[i],2000);});
  ['config','quiz0','quiz1'].forEach(function(k){if(d.choices&&typeof d.choices[k]==='number'&&d.choices[k]>=0&&d.choices[k]<3&&Math.floor(d.choices[k])===d.choices[k]){s.choices[k]=d.choices[k];}});
  ['query','evidence','config','quiz0','quiz1'].forEach(function(k){if(d.attempts&&typeof d.attempts[k]==='number'&&isFinite(d.attempts[k])){s.attempts[k]=Math.max(0,Math.min(999,Math.floor(d.attempts[k])));}});
  ['title','severity','asset','time','evidence','facts','unknowns','action'].forEach(function(k){s.ticket[k]=string(d.ticket&&d.ticket[k],2500);});
  if(!ticketValid(s.ticket,lab)){s.ticketComplete=false;}
  return s;
}
function sanitize(raw,labs,assessments){var s=fresh();if(!raw||raw.version!==1||typeof raw.days!=='object'||!raw.days){throw Error('This is not a compatible SOC Sentinel v1 progress file.');}
  s.lastDay=typeof raw.lastDay==='number'&&raw.lastDay>=1&&raw.lastDay<=labs.length?Math.floor(raw.lastDay):1;
  labs.forEach(function(lab){if(own(raw.days,String(lab.day))){s.days[String(lab.day)]=sanitizeDay(raw.days[String(lab.day)],lab);}});
  assessments.forEach(function(a){var p=raw.assessment&&raw.assessment[a.id];if(p&&typeof p==='object'){
    var t={best:0,attempts:0,lastScore:0,answers:[]};['best','lastScore'].forEach(function(k){if(typeof p[k]==='number'&&isFinite(p[k])){t[k]=Math.max(0,Math.min(a.questions.length,Math.floor(p[k])));}});
    if(typeof p.attempts==='number'&&isFinite(p.attempts)){t.attempts=Math.max(0,Math.min(999,Math.floor(p.attempts)));}
    if(Array.isArray(p.answers)){t.answers=p.answers.slice(0,a.questions.length).map(function(v){return typeof v==='number'&&Math.floor(v)===v&&v>=0&&v<=2?v:-1;});}s.assessment[a.id]=t;
  }});var draft=raw.assessmentDraft;if(draft&&typeof draft==='object'&&Array.isArray(draft.answers)){var a=assessments.filter(function(x){return x.id===draft.id;})[0];if(a&&typeof draft.started==='number'&&isFinite(draft.started)&&draft.started>0&&draft.started<=Date.now()+10000){s.assessmentDraft={id:a.id,started:draft.started,answers:a.questions.map(function(q,i){var v=draft.answers[i];return typeof v==='number'&&v>=0&&v<=2&&Math.floor(v)===v?v:-1;})};}}return s;}
function scoreDay(d){if(!d){return 0;}return (d.queryPassed?1:0)+(d.evidencePassed?1:0)+(d.configPassed?1:0)+(d.quizPassed[0]?1:0)+(d.quizPassed[1]?1:0)+(d.ticketComplete?1:0)+(d.interviewDone[0]?1:0)+(d.interviewDone[1]?1:0);}
function complete(d){return scoreDay(d)===8;}
function ticketValid(t,lab){if(!t){return false;}if(['title','severity','asset','time','evidence','facts','unknowns','action'].some(function(k){return trim(t[k]).length<(k==='severity'?3:k==='facts'||k==='action'||k==='unknowns'?12:k==='evidence'?3:4);})){return false;}
  return lab.rows.some(function(r){var re=new RegExp('\\b'+r.id+'\\b','i');return re.test(t.evidence);});}
function ticketText(lab,t){return 'SOC SENTINEL — SIMULATED TRAINING INCIDENT\nDay '+lab.day+' | '+lab.title+'\n\nTitle: '+(t.title||'')+'\nSeverity (proposed): '+(t.severity||'')+'\nAffected asset / account: '+(t.asset||'')+'\nTime window / timezone: '+(t.time||'')+'\nEvidence IDs / sources: '+(t.evidence||'')+'\n\nObserved facts / analysis:\n'+(t.facts||'')+'\n\nUnknowns / impact limits:\n'+(t.unknowns||'')+'\n\nActions taken / recommended next action:\n'+(t.action||'')+'\n\nTraining dataset only. Not a real incident.';}
function quizScore(questions,answers){return questions.reduce(function(n,q,i){return n+(answers[i]===q.answer?1:0);},0);}
root.SentinelEngine={parseQuery:parseQuery,makeQuery:makeQuery,execute:execute,judgeQuery:judgeQuery,newDay:newDay,fresh:fresh,sanitize:sanitize,scoreDay:scoreDay,complete:complete,simulationNeeded:simulationNeeded,ticketValid:ticketValid,ticketText:ticketText,quizScore:quizScore,sameSet:sameSet,trim:trim,copy:copy};
})(typeof module!=='undefined'&&module.exports?module.exports:window);
