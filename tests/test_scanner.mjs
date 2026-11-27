import test from 'node:test';
import assert from 'node:assert/strict';
import {QTraceScanner,QTraceScanError,createScannerTransport} from '../javascript/qtrace-scanner.mjs';
const config={endpoint:'https://collector.example.invalid',research_endpoint:'https://research.example.invalid',collector_token:'offline-test-token'};
const local=()=>new QTraceScanner({config,transport:async payload=>payload});

test('findings retain declared evidence and remain reported',()=>{
 const finding=local().pluginFinding({asset:'demo-service',cve:'cve-2021-44228',cvssScore:9.8,port:443,solution:'Review vendor guidance',references:['https://example.invalid/advisory']});
 assert.equal(finding.cve_id,'CVE-2021-44228');assert.equal(finding.cvss_score,9.8);assert.equal(finding.severity,'critical');
 assert.equal(finding.port,'443');assert.equal(finding.status,'reported');assert.equal(finding.solution,'Review vendor guidance');
});

test('unknown CVSS remains unknown and invalid input is rejected',()=>{
 assert.equal(local().pluginFinding({asset:'demo-service'}).cvss_score,-1);
 for(const input of [{asset:''},{asset:'demo',cve:'invalid'},{asset:'demo',cvssScore:true},{asset:'demo',cvssScore:11},{asset:'demo',cvssScore:-2}])
  assert.throws(()=>local().pluginFinding(input));
});

test('scan records require declared targets and bounded findings',async()=>{
 await assert.rejects(()=>local().submitScan({name:'No targets'}),/authorized target/);
 await assert.rejects(()=>local().submitScan({name:'Too many',targets:['demo'],findings:Array.from({length:201},()=>({asset:'demo'}))}),/200/);
 const result=await local().submitScan({name:'Review',targets:['demo','demo'],findings:[{asset:'demo',cvssScore:-1}]});
 assert.equal(result.action,'scan');assert.deepEqual(result.scan.targets,['demo']);assert.equal(result.nonSensitive,true);
 assert.equal(result.scan.findings[0].cvss_score,-1);
});

test('finding submissions reject empty and oversized batches',async()=>{
 await assert.rejects(()=>local().submitFindings([]),/1–100/);
 await assert.rejects(()=>local().submitFindings(Array.from({length:101},()=>({asset:'demo'}))),/1–100/);
 const result=await local().submitFindings([{asset:'demo',cve:'CVE-2021-44228'}]);
 assert.equal(result.action,'findings');assert.equal(result.findings[0].status,'reported');
});

test('research requires explicit opt-in before any request',async()=>{
 let calls=0;const scanner=local();
 await assert.rejects(()=>scanner.research(['public-package'],{fetchImpl:async()=>{calls++;}}),/Confirm/);
 assert.equal(calls,0);
});

test('research sends only the supplied query context to the configured endpoint',async()=>{
 let sent;const scanner=local();
 const result=await scanner.research(['CVE-2021-44228'],{targets:['declared-demo'],confirmInternetLookup:true,fetchImpl:async(url,options)=>{
  assert.equal(url,new URL(config.research_endpoint).href);sent=JSON.parse(options.body);
  return {ok:true,status:200,json:async()=>({plugins:[],sources:[]})};
 }});
 assert.deepEqual(sent.queries,['CVE-2021-44228']);assert.deepEqual(sent.targets,['declared-demo']);assert.equal(sent.confirmInternetLookup,true);
 assert.deepEqual(result.plugins,[]);
});

test('collector transport uses HTTPS and explicit non-sensitive delivery',async()=>{
 assert.throws(()=>createScannerTransport({...config,endpoint:'http://example.invalid'}),/HTTPS/);
 let body;const send=createScannerTransport(config,{fetchImpl:async(url,options)=>{
  assert.equal(url,config.endpoint+'/');body=JSON.parse(options.body);return {ok:true,status:200,json:async()=>({saved:true})};
 }});
 assert.deepEqual(await send({action:'scan',scan:{name:'demo'}}),{saved:true});assert.equal(body.nonSensitive,true);
});

test('failed delivery reports uncertainty without automatic retries',async()=>{
 let calls=0;const send=createScannerTransport(config,{fetchImpl:async()=>{calls++;throw Error('offline');}});
 await assert.rejects(()=>send({action:'scan'}),error=>error instanceof QTraceScanError&&error.uncertain===true);
 assert.equal(calls,1);
});
