import fs from 'node:fs';
import lighthouse from 'lighthouse';
import {chromium} from 'playwright';
import {spawn} from 'node:child_process';
const state=JSON.parse(fs.readFileSync('.auth/student.json','utf8'));
const port=9222;
const origin='http://127.0.0.1:8766';
const chrome=spawn(chromium.executablePath(),['--headless','--no-sandbox','--disable-dev-shm-usage','--remote-debugging-port='+port,'--remote-debugging-address=127.0.0.1','--user-data-dir='+process.env.RUNNER_TEMP+'/quality-lighthouse','about:blank'],{stdio:'ignore'});
try {
    for(let i=0;i<60;i++){
        try{const response=await fetch('http://127.0.0.1:'+port+'/json/version');if(response.ok)break;}catch{}
        if(i===59)throw new Error('Chrome debugging endpoint unavailable');
        await new Promise(resolve=>setTimeout(resolve,500));
    }
    const browser=await chromium.connectOverCDP('http://127.0.0.1:'+port);
    const context=browser.contexts()[0];
    await context.addCookies(state.cookies);
    const page=await context.newPage();
    await page.goto(origin+'/local/qualitytest/index.php');
    if(!await page.locator('#quality-fixture').isVisible())throw new Error('Lighthouse session not authenticated');
    await page.close();
    const result=await lighthouse(origin+'/local/qualitytest/index.php',{port,output:['html','json'],onlyCategories:['performance'],disableStorageReset:true,logLevel:'error'});
    if(!result || result.lhr.runtimeError)throw new Error('Lighthouse run failed');
    if(!new URL(result.lhr.finalDisplayedUrl).pathname.includes('/local/qualitytest/index.php'))throw new Error('Lighthouse audited wrong page');
    fs.mkdirSync('results/lighthouse',{recursive:true});
    fs.writeFileSync('results/lighthouse/index.html',result.report[0]);
    const audits=result.lhr.audits;
    const metrics={status:'Untested',score:result.lhr.categories.performance.score,
        lcpMs:audits['largest-contentful-paint']?.numericValue,
        cls:audits['cumulative-layout-shift']?.numericValue,
        tbtMs:audits['total-blocking-time']?.numericValue,
        fcpMs:audits['first-contentful-paint']?.numericValue,
        limitation:'Single lab run, not field Core Web Vitals or INP. Provisional fixture-specific budgets.'};
    const budget=JSON.parse(fs.readFileSync('performance-budgets.json','utf8')).lab;
    const checks=[['score',budget.minScore,true],['lcpMs',budget.maxLcpMs,false],['cls',budget.maxCls,false],['tbtMs',budget.maxTbtMs,false],['fcpMs',budget.maxFcpMs,false]];
    metrics.budgets=budget;
    metrics.status=checks.every(([key,limit,min])=>Number.isFinite(metrics[key])&&(min?metrics[key]>=limit:metrics[key]<=limit))?'Pass':'Fail';
    fs.writeFileSync('results/lighthouse/metrics.json',JSON.stringify(metrics,null,2));
    console.log(JSON.stringify(metrics));
    if(metrics.status==='Fail') process.exitCode=1;
}finally{chrome.kill();}
