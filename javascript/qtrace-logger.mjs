/* QTRACE Logger SDK 1.0.0 — explicit application logging, no automatic collection. */
export function extractCveIds(value){return [...new Set((String(value||'').match(/\bCVE-\d{4}-\d{4,19}\b/gi)||[]).map(v=>v.toUpperCase()))].slice(0,100);}
const LEVELS=['debug','info','warning','error','critical'];
const secretKey=/password|passwd|secret|token|authorization|cookie|api[_-]?key/i;
function redactText(v){return String(v).replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,'[EMAIL REDACTED]').replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,'Bearer [TOKEN REDACTED]').replace(/((?:password|passwd|api[_-]?key|access[_-]?token|secret)\s*["']?\s*[:=]\s*["']?)[^\s,"'}]+/gi,'$1[REDACTED]');}
function clean(value,depth=0,seen=new WeakSet()){
 if(depth>8)return '[DEPTH LIMIT]';if(typeof value==='string')return redactText(value);if(value===null||typeof value==='number'||typeof value==='boolean')return value;
 if(typeof value!=='object')return String(value);if(seen.has(value))return '[CIRCULAR]';seen.add(value);
 const result=Array.isArray(value)?value.map(v=>clean(v,depth+1,seen)):Object.fromEntries(Object.entries(value).map(([k,v])=>[k,secretKey.test(k)?'[REDACTED]':clean(v,depth+1,seen)]));seen.delete(value);return result;
}
export class QTraceDeliveryError extends Error{constructor(message,{uncertain=false,receipt=null}={}){super(message);this.name='QTraceDeliveryError';this.uncertain=uncertain;this.receipt=receipt;}}
export function createCollectorTransport(config,{fetchImpl=globalThis.fetch}={}){
 if(!config?.endpoint||!config?.collector_token)throw Error('Load the downloaded qtrace.config.json first.');
 const url=new URL(config.endpoint);if(url.protocol!=='https:')throw Error('Collector endpoint must use HTTPS.');
 return async events=>{
  let response;try{response=await fetchImpl(url.href,{method:'POST',headers:{'Content-Type':'application/json','X-QTrace-Token':config.collector_token},body:JSON.stringify({events,source:config.source||'sdk',nonSensitive:true}),signal:AbortSignal.timeout(30000)});}catch{throw new QTraceDeliveryError('Delivery was not confirmed. Check QTRACE before retrying; the server may have saved events.',{uncertain:true});}
  let receipt;try{receipt=await response.json();}catch{throw new QTraceDeliveryError('Invalid collector receipt. Check QTRACE before retrying.',{uncertain:true});}
  if(!response.ok)throw new QTraceDeliveryError(receipt.error||'Collector rejected the request.',{uncertain:response.status>=500,receipt});
  return receipt;
 };
}
export async function loadPortalConfig(path=new URL('../qtrace.config.json',import.meta.url)){
 if(typeof process!=='undefined'&&process.versions?.node){const fs=await import('node:fs/promises');return JSON.parse(await fs.readFile(path,'utf8'));}
 throw Error('Keep collector credentials on a server. Browser applications should send through their own authenticated backend.');
}
export class QTraceLogger{
 #queue=[];#flushing=false;
 constructor({source,host='',service='',minLevel='info',maxBuffer=500,sink=null,transport=null}={}){
  if(typeof source!=='string'||!source.trim()||source.length>120)throw Error('Set a source name of 1–120 characters.');
  if(!LEVELS.includes(minLevel)||!Number.isInteger(maxBuffer)||maxBuffer<1||maxBuffer>5000)throw Error('Invalid level or buffer limit.');
  Object.assign(this,{source:source.trim(),host:String(host).slice(0,200),service:String(service).slice(0,120),minLevel,maxBuffer,sink,transport});
 }
 log(severity,message,context={}){
  if(severity==='warn')severity='warning';if(!LEVELS.includes(severity))throw Error('Invalid log severity.');
  if(LEVELS.indexOf(severity)<LEVELS.indexOf(this.minLevel))return null;
  if(typeof message!=='string'||!message.trim())throw Error('A non-empty message is required.');
  if(this.#queue.length>=this.maxBuffer)throw Error('QTRACE buffer full. Flush or drain it; no record was dropped silently.');
  const event=clean({timestamp:new Date().toISOString(),source:this.source,host:this.host,service:this.service,severity,message,context});
  const cves=extractCveIds(JSON.stringify(event));if(cves.length)event.cve_ids=cves;
  if(JSON.stringify(event).length>16000)throw Error('Event exceeds the 16,000-character limit.');
  if(this.sink)this.sink(structuredClone(event));this.#queue.push(event);return structuredClone(event);
 }
 debug(m,c){return this.log('debug',m,c)}info(m,c){return this.log('info',m,c)}warning(m,c){return this.log('warning',m,c)}warn(m,c){return this.warning(m,c)}error(m,c){return this.log('error',m,c)}critical(m,c){return this.log('critical',m,c)}
 vulnerability(cve,{asset,title='',component='',version='',cvssScore=-1,cvssVersion='',cvssSource='',evidence=''}={}){
  cve=String(cve).toUpperCase();if(!/^CVE-\d{4}-\d{4,19}$/.test(cve)||typeof asset!=='string'||!asset.trim())throw Error('A CVE ID and declared asset are required.');
  if(typeof cvssScore!=='number'||!Number.isFinite(cvssScore)||(cvssScore!==-1&&(cvssScore<0||cvssScore>10)))throw Error('CVSS must be 0–10 or -1 for unknown.');
  const severity=cvssScore>=9?'critical':cvssScore>=7?'error':cvssScore>=4||cvssScore<0?'warning':'info';
  return this.log(severity,'Vulnerability report '+cve+': '+(title||component||asset),{qtrace_vulnerability:{cve_id:cve,asset:asset.slice(0,200),title:title||'Review '+cve,component,version,cvss_score:cvssScore,cvss_version:cvssVersion,cvss_source:cvssSource,evidence,status:'reported'}});
 }
 async checkDependencies(packages,{confirmPublicLookup=false,asset='',fetchImpl=globalThis.fetch}={}){
  if(!confirmPublicLookup)throw Error('Authorize public disclosure of package names and versions to OSV.');
  if(!Array.isArray(packages)||!packages.length||packages.length>20||packages.some(p=>!['npm','PyPI'].includes(p.ecosystem)||typeof p.name!=='string'||!p.name.trim()||p.name.length>200||typeof p.version!=='string'||!p.version.trim()||p.version.length>100))throw Error('Supply 1–20 exact npm or PyPI package versions.');
  const results=[];
  for(const pkg of packages){
   const response=await fetchImpl('https://api.osv.dev/v1/query',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({package:{name:pkg.name,ecosystem:pkg.ecosystem},version:pkg.version}),signal:AbortSignal.timeout(15000)});
   if(!response.ok)throw Error('OSV lookup failed; no clear result is confirmed.');const raw=await response.text();if(raw.length>3000000)throw Error('OSV response exceeds 3 MB.');const data=JSON.parse(raw);
   const advisories=(data.vulns||[]).filter(v=>!v.withdrawn).slice(0,100).map(v=>({id:v.id,cves:[...new Set([v.id,...(v.aliases||[])].filter(id=>/^CVE-\d{4}-\d{4,19}$/.test(id)))],summary:String(v.summary||v.details||'').slice(0,2000)}));
   for(const advisory of advisories){if(advisory.cves.length){for(const cve of advisory.cves)this.vulnerability(cve,{asset:asset||pkg.name,title:advisory.summary,component:pkg.name,version:pkg.version,evidence:'OSV package/version match '+advisory.id+'; validate deployed asset applicability.'});}else this.warning('OSV package advisory '+advisory.id,{package:pkg.name,version:pkg.version,ecosystem:pkg.ecosystem,osv_id:advisory.id,applicability:'unverified'});}
   results.push({...pkg,advisories,truncated:!!data.next_page_token||(data.vulns||[]).length>100});
  }
  return results;
 }
 get pending(){return this.#queue.length}
 toNDJSON(){return this.#queue.map(e=>JSON.stringify(e)).join('\n')+(this.#queue.length?'\n':'')}
 drain(){if(this.#flushing)throw Error('Cannot drain during delivery.');const result=structuredClone(this.#queue);this.#queue=[];return result}
 async flush({confirmNonSensitive=false}={}){
  if(!confirmNonSensitive)throw Error('Confirm that these logs contain only permitted non-sensitive data.');
  if(!this.transport)throw Error('Configure a collector transport first.');if(this.#flushing)throw Error('A flush is already running.');
  this.#flushing=true;let imported=0;
  try{
   const pending=[...this.#queue];
   while(pending.length){
    const batch=[];let size=0;while(pending.length&&batch.length<100){const next=JSON.stringify(pending[0]).length+1;if(batch.length&&size+next>800000)break;size+=next;batch.push(pending.shift());}
    const receipt=await this.transport(structuredClone(batch));const failures=receipt?.failures;
    if(receipt?.total!==batch.length||!Number.isInteger(receipt.imported)||!Array.isArray(failures)||failures.some(f=>!Number.isInteger(f.index)||f.index<0||f.index>=batch.length)||new Set(failures.map(f=>f.index)).size!==failures.length||receipt.imported!==batch.length-failures.length)throw new QTraceDeliveryError('Invalid receipt. Check QTRACE before retrying.',{uncertain:true});
    const failed=new Set(failures.map(f=>f.index)),saved=new Set(batch.filter((_,i)=>!failed.has(i)));this.#queue=this.#queue.filter(e=>!saved.has(e));imported+=receipt.imported;
    if(failures.length)throw new QTraceDeliveryError('Partial delivery. Only failed and unsent events remain buffered.',{receipt:{...receipt,imported_total:imported}});
   }
   return {imported,pending:this.#queue.length};
  }finally{this.#flushing=false}
 }
}
