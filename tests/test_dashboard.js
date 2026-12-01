'use strict';
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
class Element{
  constructor(tag){this.tagName=tag;this.children=[];this.attributes={};this.className='';this.textContent='';this.classList={add:k=>{this.className+=' '+k;}};}
  append(...items){this.children.push(...items);}
  replaceChildren(...items){this.children=items;}
  setAttribute(k,v){this.attributes[k]=v;}
  querySelectorAll(tag){return this.children.flatMap(c=>c instanceof Element?[(c.tagName===tag?c:null),...c.querySelectorAll(tag)].filter(Boolean):[]);}
}
const nodes=new Map(),doc={getElementById(id){if(!nodes.has(id))nodes.set(id,new Element('div'));return nodes.get(id);},createElement:t=>new Element(t),createElementNS:(ns,t)=>new Element(t),addEventListener(){}};
const context=vm.createContext({document:doc,window:{addEventListener(){}},console});
vm.runInContext(fs.readFileSync('static/app.js','utf8'),context);
const run=s=>vm.runInContext(s,context);
assert.equal(run("timestampMs('2026-12-01T00:00:00Z')"),Date.parse('2026-12-01T00:00:00Z'));
assert.equal(run("timestampMs('1700000000.125')"),1700000000125);
assert.ok(Number.isNaN(run("timestampMs('2026-12-01 12:00:00,123')")));
assert.ok(Number.isNaN(run("timestampMs('2026-12-01T12:00:00')")));
run("renderActivity([],true)");assert.equal(nodes.get('activityChart').children[0].tagName,'p');
run("renderActivity([{observed_at:'2026-12-01T12:00:00Z'},{observed_at:'2026-12-01T12:00:01Z'},{observed_at:'unknown'}],true)");
assert.equal(nodes.get('activityChart').querySelectorAll('svg').length,1);assert.match(nodes.get('chartNote').textContent,/1 without/);assert.match(nodes.get('activityChart').children[0].attributes['aria-label'],/Timeline of 2 records/);
run("renderDistribution({signature:4,'ml-anomaly':2,'auth-failure':10})");assert.match(nodes.get('distributionChart').querySelectorAll('svg')[0].attributes['aria-label'],/Filter matches 10/);assert.ok(nodes.get('distributionChart').querySelectorAll('text').some(n=>n.textContent==='16'));
assert.equal(run("packetTable([]).querySelectorAll('table').length"),0);
assert.equal(run("packetTable([{kind:'packet',source_ip:'192.0.2.1',destination_ip:'198.51.100.1',source_port:12345,destination_port:443,protocol:'TCP',observed_at:'1700000000',details:{frame:9,frame_length:64,ipv4_ttl:62,tcp_flags:'0x12',capture_sha256:'a'.repeat(64)}}]).querySelectorAll('a')[0].href"),'/api/captures/'+'a'.repeat(64));
console.log('PASS: chart timestamp handling, empty states, live count rendering, packet table and retained-capture link. DOM test double; not a real browser.');
