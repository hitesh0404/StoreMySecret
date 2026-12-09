const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('backend/admin.py', 'utf8').split('ADMIN_SCRIPT = r"""')[1].split('"""')[0];
const value = {textContent:'••••••••'}, status = {}, label = {}, slash = {style:{}};
const attrs = {'aria-controls':'token-1','aria-expanded':'false'};
const button = {dataset:{recordId:'1'}, getAttribute:k=>attrs[k], setAttribute:(k,v)=>attrs[k]=v,
 querySelector:s=>s==='.label'?label:slash, parentElement:{querySelector:()=>status},
 addEventListener:(_,fn)=>button.click=fn};
const portal = {dataset:{open:'true'},addEventListener:(_,fn)=>portal.click=fn};
const portalState = {}, portalStatus = {};
let calls=0, request, fail=false;
const sandbox = {document:{querySelector:()=>({content:'synthetic-csrf'}),querySelectorAll:()=>[button],
 getElementById:id=>({'token-1':value,'portal-toggle':portal,'portal-state':portalState,'portal-status':portalStatus})[id]},
 window:{addEventListener:(_,fn)=>sandbox.pagehide=fn}, AbortController,setTimeout,clearTimeout,
 fetch:async(url,options)=>{calls++;request={url,...options};return {ok:!fail,status:fail?403:200,
 json:async()=>url==='/admin/reveal'?{content:'<script>synthetic-only</script>'}:{is_open:JSON.parse(options.body).is_open}};}};
(async()=>{
 vm.runInNewContext(source,sandbox);
 await button.click();
 assert.equal(value.textContent,'<script>synthetic-only</script>');
 assert.equal(request.method,'POST');assert.equal(request.credentials,'same-origin');
 assert.equal(request.cache,'no-store');assert.equal(request.headers['X-CSRF-Token'],'synthetic-csrf');
 assert.equal(attrs['aria-expanded'],'true');assert.equal(label.textContent,'Hide');
 await button.click();assert.equal(value.textContent,'••••••••');assert.equal(calls,1);
 await button.click();assert.equal(calls,2);
 sandbox.pagehide();assert.equal(value.textContent,'••••••••');
 fail=true;await button.click();assert.match(status.textContent,/Refresh this page/);
 assert.equal(button.disabled,false);assert.equal(value.textContent,'••••••••');
 fail=false;await portal.click();assert.equal(portal.dataset.open,'false');assert.equal(portalState.textContent,'Closed');
 await portal.click();assert.equal(portal.dataset.open,'true');
 console.log('Admin UI checks passed: inline show/hide, authenticated POST, errors, cleanup, close/reopen.');
})().catch(error=>{console.error(error);process.exitCode=1;});
