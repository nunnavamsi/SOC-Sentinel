'use strict';
var CACHE = 'soc-sentinel-app-a39a9f0e6677';
var FILES = ['./index.html','./manifest.json','./icon-180.png','./icon-192.png','./icon-512.png'];
var BASE = new URL('./', self.location.href);
var allowed = FILES.map(function (file) { return new URL(file, BASE).href; });
self.addEventListener('install',function(event){
  event.waitUntil(caches.open(CACHE).then(function(cache){return cache.addAll(FILES);}).then(function(){return self.skipWaiting();}));
});
self.addEventListener('activate',function(event){
  event.waitUntil(caches.keys().then(function(keys){return Promise.all(keys.filter(function(k){return k.indexOf('soc-sentinel-app-')===0 && k!==CACHE;}).map(function(k){return caches.delete(k);}));}).then(function(){return self.clients.claim();}));
});
self.addEventListener('fetch',function(event){
  var request=event.request;
  if(request.method!=='GET'){return;}
  var url = new URL(request.url);
  if(url.origin!==BASE.origin){return;}
  if(request.mode==='navigate' && (url.pathname===BASE.pathname || url.pathname===new URL('./index.html',BASE).pathname)){
    event.respondWith(fetch(request).then(function(response){
      if(!response.ok){return caches.match(new URL('./index.html',BASE).href).then(function(cached){return cached||response;});}
      var copy=response.clone();
      return caches.open(CACHE).then(function(cache){return cache.put(new URL('./index.html',BASE).href,copy);}).then(function(){return response;},function(){return response;});
    }).catch(function(){return caches.match(new URL('./index.html',BASE).href);}));
  }else if(allowed.indexOf(url.href)!==-1){
    event.respondWith(caches.match(request).then(function(cached){return cached||fetch(request);}));
  }
});
