const fs=require('fs'),vm=require('vm'),assert=require('assert');
const base='https://training.example/';
const handlers={},store=new Map(),deleted=[];
const self={location:{href:base+'sw.js'},addEventListener:(t,f)=>handlers[t]=f,skipWaiting:()=>Promise.resolve(),clients:{claim:()=>Promise.resolve()}};
const caches={open:()=>Promise.resolve({addAll:files=>{files.forEach(f=>store.set(new URL(f,base).href,{ok:true,body:f}));return Promise.resolve()},put:(key,val)=>{store.set(key,val);return Promise.resolve()}}),match:req=>Promise.resolve(store.get(typeof req==='string'?req:req.url)),keys:()=>Promise.resolve(['soc-sentinel-app-old','third-party-cache']),delete:k=>{deleted.push(k);return Promise.resolve(true)}};
let offline=false, calls=0;
const fetch=req=>{calls++;return offline?Promise.reject(new Error('offline')):Promise.resolve({ok:true,body:'network',clone(){return {ok:true,body:this.body}}})};
vm.runInNewContext(fs.readFileSync(__dirname+'/public/sw.js','utf8'),{self,caches,fetch,URL,Promise});
function life(name){let p;handlers[name]({waitUntil:v=>p=v});return p}
function run(url,mode,method){let p;handlers.fetch({request:{url,mode,method},respondWith:v=>p=v});return p}
(async()=>{await life('install'); assert.equal(store.size,5);await life('activate');assert.deepEqual(deleted,['soc-sentinel-app-old']);assert.equal((await run(base,'navigate','GET')).body,'network');offline=true;assert.equal((await run(base,'navigate','GET')).body,'network');assert.equal((await run(base+'manifest.json','cors','GET')).body,'./manifest.json');assert.equal(run('https://other.example/','navigate','GET'),undefined);assert.equal(run(base+'private','cors','GET'),undefined);assert.equal(run(base,'navigate','POST'),undefined);assert.equal(calls,2); console.log('PASS: service worker install, scope, cache migration, network-first, offline fallback, static cache and excluded requests. Simulated environment only.');})().catch(e=>{console.error(e);process.exit(1)});
