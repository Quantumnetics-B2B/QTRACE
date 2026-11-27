import {QTraceScanner} from '../javascript/qtrace-scanner.mjs';
const scanner=new QTraceScanner({
 config:{endpoint:'https://collector.example.invalid'},
 transport:async payload=>({mode:'offline-example',payload})
});
const finding=scanner.pluginFinding({
 asset:'declared-demo-service',cve:'CVE-2021-44228',
 title:'Illustrative finding for analyst review',cvssScore:-1,
 solution:'Verify the deployed component and review the vendor advisory.'
});
const result=await scanner.submitScan({
 name:'Local example',targets:['declared-demo-service'],findings:[finding]
});
console.log(JSON.stringify(result,null,2));
