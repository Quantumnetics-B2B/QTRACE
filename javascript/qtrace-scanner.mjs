/* QTRACE Scanner 1.1.0 — research-driven vulnerability reporting. No network scanning. */
export const QTRACE_SCANNER_VERSION='1.1.0';
export const POLICIES=[
 {id:'basic-network-scan',name:'Basic ****** Scan',family:'General',queries:['operating system','network service','remote access appliance','web server']},
 {id:'credentialed-patch-audit',name:'Credentialed Patch Audit',family:'Patch management',queries:['operating system patch level','installed package','runtime version']},
 {id:'web-application-tests',name:'Web Application Tests',family:'Web applications',queries:['web framework','cms plugin','javascript library','api gateway']},
 {id:'external-attack-surface',name:'External Attack Surface',family:'Perimeter',queries:['vpn appliance','firewall','edge gateway','exposed admin interface']},
 {id:'cloud-posture',name:'Cloud & Container Posture',family:'Cloud',queries:['container image','kubernetes','cloud storage','iam policy']},
 {id:'dependency-audit',name:'Dependency Audit',family:'Software supply chain',queries:['npm package','pypi package','container base image','build dependency']},
 {id:'active-directory-audit',name:'Active Directory Audit',family:'Identity',queries:['domain controller','kerberos','ldap','group policy']}
];
const SEVERITIES=['critical','high','medium','low','info'];
const CVE_PATTERN=/^CVE-\d{4}-\d{4,19}$/;
const clip=(v,n)=>typeof v==='string'?v.trim().slice(0,n):'';
const strings=(v,n,max)=>Array.isArray(v)?[...new Set(v.filter(x=>typeof x==='string'&&x.trim()).map(x=>x.trim().slice(0,n)))].slice(0,max):[];
export class QTraceScanError extends Error{constructor(message,{uncertain=false,receipt=null}={}){super(message);this.name='QTraceScanError';this.uncertain=uncertain;this.receipt=receipt;}}
export function severityFromScore(score){if(typeof score!=='number'||!Number.isFinite(score)||score<0)return 'info';return score>=9?'critical':score>=7?'high':score>=4?'medium':score>0?'low':'info';}
export function createScannerTransport(config,{fetchImpl=globalThis.fetch}={}){
 if(!config?.endpoint||!config?.collector_token)throw Error('Load the downloaded qtrace.config.json first.');
 const url=new URL(config.endpoint);if(url.protocol!=='https:')throw Error('Collector endpoint must use HTTPS.');
 return async payload=>{
  let response;try{response=await fetchImpl(url.href,{method:'POST',headers:{'Content-Type':'application/json','X-QTrace-Token':config.collector_token},body:JSON.stringify({...payload,nonSensitive:true}),signal:AbortSignal.timeout(45000)});}catch{throw new QTraceScanError('Delivery was not confirmed. Check QTRACE before retrying.',{uncertain:true});}
  let receipt;try{receipt=await response.json();}catch{throw new QTraceScanError('Invalid receipt. Check QTRACE before retrying.',{uncertain:true});}
  if(!response.ok)throw new QTraceScanError(receipt.error||'The portal rejected this submission.',{uncertain:response.status>=500,receipt});
  return receipt;
 };
}
export class QTraceScanner{
 constructor({config,transport=null,logger=null}={}){
  if(!config?.endpoint)throw Error('A portal configuration is required.');
  this.config=config;this.transport=transport||createScannerTransport(config);this.logger=logger;
 }
 async research(queries,{targets=[],confirmInternetLookup=false,fetchImpl=globalThis.fetch}={}){
  if(!confirmInternetLookup)throw Error('Confirm that only public technology names will be researched.');
  const clean=strings(queries,120,10);if(!clean.length)throw Error('Supply 1–10 public technology or CVE queries.');
  const endpoint=this.config.research_endpoint;
  if(!endpoint)throw Error('This SDK build has no research endpoint. Download the SDK again.');
  const url=new URL(endpoint);if(url.protocol!=='https:')throw Error('Research endpoint must use HTTPS.');
  const response=await fetchImpl(url.href,{method:'POST',headers:{'Content-Type':'application/json','X-QTrace-Token':this.config.collector_token},body:JSON.stringify({action:'research',queries:clean,targets:strings(targets,200,20),confirmInternetLookup:true}),signal:AbortSignal.timeout(120000)});
  const data=await response.json().catch(()=>null);
  if(!response.ok||!data||!Array.isArray(data.plugins))throw new QTraceScanError(data?.error||'Research failed. No result is confirmed.',{uncertain:response.status>=500});
  return data;
 }
 pluginFinding(input={}){
  const cve=clip(input.cve || input.cve_id,40).toUpperCase(),asset=clip(input.asset,200);
  if(!asset)throw Error('A declared asset is required for every finding.');
  if(cve&&!CVE_PATTERN.test(cve))throw Error('Use a valid CVE-YYYY-NNNN identifier.');
  const suppliedScore=input.cvssScore ?? input.cvss_score;
  if(typeof suppliedScore==='boolean')throw Error('CVSS must be a number.');
  const score=suppliedScore===-1||suppliedScore==null?null:Number(suppliedScore);
  if(score!==null&&(!Number.isFinite(score)||score<0||score>10))throw Error('CVSS must be 0–10, or omit it when unknown.');
  const severity=SEVERITIES.includes(input.severity)?input.severity:severityFromScore(score);
  return {
   plugin_id:clip(input.pluginId||input.plugin_id,40),plugin_name:clip(input.pluginName||input.plugin_name||input.title,200),
   plugin_family:clip(input.family || input.plugin_family,100),severity,cve_id:cve,asset,port:clip(input.port == null ? "" : String(input.port),20),protocol:clip(input.protocol,20),
   title:clip(input.title,300)||(cve?'Review '+cve:'Finding'),synopsis:clip(input.synopsis,1000),
   description:clip(input.description,4000),solution:clip(input.solution,4000),component:clip(input.component,200),
   version:clip(input.version,100),cvss_score:score===null?-1:score,cvss_vector:clip(input.cvssVector || input.cvss_vector,200),
   cvss_version:clip(input.cvssVersion || input.cvss_version,10),references:strings(input.references,500,20),
   exploit_available:(input.exploitAvailable ?? input.exploit_available)===true,patch_available:(input.patchAvailable ?? input.patch_available)===true,
   plugin_output:clip(input.output || input.plugin_output,4000),published_at:clip(input.publishedAt,40),status:'reported',source:'sdk'
  };
 }
 async submitFindings(findings,{scan=null}={}){
  const list=(Array.isArray(findings)?findings:[]).map(f=>this.pluginFinding(f));
  if(!list.length||list.length>100)throw Error('Submit 1–100 findings per request.');
  return this.transport({action:'findings',findings:list,scan:scan?{name:clip(scan.name,120),template:clip(scan.template,80),targets:strings(scan.targets,200,20)}:null});
 }
 async submitScan({name,template='basic-network-scan',targets=[],findings=[],engine='sdk'}={}){
  const list=(Array.isArray(findings)?findings:[]).map(f=>this.pluginFinding(f));
  if(list.length>200)throw Error('Submit at most 200 findings per scan.');
  const scan={name:clip(name,120)||'SDK scan',template:clip(template,80)||'basic-network-scan',targets:strings(targets,200,20),engine,findings:list};
  if(!scan.targets.length)throw Error('Declare at least one authorized target.');
  return this.transport({action:'scan',scan,nonSensitive:true});
 }
}
