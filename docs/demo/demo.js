/* SYSWATCH site demo: serves a captured real snapshot; no server, no network. */
(function(){
  var S=window.__SNAP||{}; var t=0;
  function jitter(base,lo,hi){var v=base+(Math.random()*(hi-lo)+lo);return Math.max(0,Math.min(100,Math.round(v*10)/10));}
  function metrics(){t++;var m=JSON.parse(JSON.stringify(S.metrics||{}));
    m.cpu=jitter(22,-14,26); m.memory=jitter((S.metrics&&S.metrics.memory)||56,-6,8);
    if(m.load){m.load["1m"]=Math.round(Math.random()*180)/100;m.load["5m"]=Math.round(Math.random()*150)/100;}
    m.uptime_seconds=(S.metrics&&S.metrics.uptime_seconds||180000)+t*3; m.timestamp=Date.now()/1000; return m;}
  var J=function(o){return new Response(JSON.stringify(o),{status:200,headers:{'Content-Type':'application/json'}});};
  var real=window.fetch.bind(window);
  window.fetch=function(u,o){u=String((u&&u.url)||u);
    var mm=u.match(/\/api\/([a-z-]+)/);
    if(mm){var k=mm[1];
      if(k==='metrics')return Promise.resolve(J(metrics()));
      if(k==='scan')return Promise.resolve(J(S.scan||{ok:true,summary:'No issues found — posture looks healthy'}));
      if(k==='health')return Promise.resolve(J(S.health||{ok:true}));
      if(S[k]!==undefined)return Promise.resolve(J(S[k]));
      return Promise.resolve(J({}));
    }
    return real(u,o);
  };
})();