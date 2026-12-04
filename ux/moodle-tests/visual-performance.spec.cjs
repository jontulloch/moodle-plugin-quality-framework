const {test, expect} = require('@playwright/test');
const fs = require('node:fs');
const path = require('node:path');
const {PNG} = require('pngjs');
const fixturePath = '/local/qualitytest/index.php';
const root = path.resolve(__dirname, '../results/visual');
const approved = path.resolve(__dirname, '../baselines');
const threshold = 0.005;
const budgets = require('../performance-budgets.json').resource;
const controlPath = fixturePath+'?control=1';
async function capture(page) {
    await page.evaluate(() => document.fonts.ready);
    return page.locator('#quality-fixture').screenshot({animations:'disabled', caret:'hide', scale:'css'});
}
async function compare(a,b) {
    const pixelmatch = (await import('pixelmatch')).default;
    const first = PNG.sync.read(a), second = PNG.sync.read(b);
    if (first.width !== second.width || first.height !== second.height) {
        return {dimensionMismatch:true, ratio:1};
    }
    const diff = new PNG({width:first.width,height:first.height});
    const count = pixelmatch(first.data,second.data,diff.data,first.width,first.height,{threshold:0.1});
    return {dimensionMismatch:false, ratio:count/(first.width*first.height), diff:PNG.sync.write(diff)};
}
for (const width of [320,390,768,1280]) {
    test('visual candidate and comparison at '+width+'px', async ({page},info) => {
        await page.setViewportSize({width,height:900});
        await page.goto(fixturePath);
        await expect(page.locator('#quality-fixture article')).toHaveCount(2);
        const image = await capture(page);
        fs.mkdirSync(root,{recursive:true});
        const name = 'feedback-'+width+'.png';
        fs.writeFileSync(path.join(root,name),image);
        const baseline = path.join(approved,name);
        let evidence = {width, threshold, status:'Untested: baseline approval required'};
        if (fs.existsSync(baseline)) {
            const result = await compare(fs.readFileSync(baseline),image);
            if (result.diff) fs.writeFileSync(path.join(root,'diff-'+name),result.diff);
            evidence = {width,threshold,ratio:result.ratio,dimensionMismatch:result.dimensionMismatch,
                status:result.ratio<=threshold?'Pass':'Fail'};
        }
        fs.writeFileSync(path.join(root,'feedback-'+width+'.json'),JSON.stringify(evidence,null,2));
        await info.attach('visual-status',{body:JSON.stringify(evidence),contentType:'application/json'});
        await info.attach('candidate',{body:image,contentType:'image/png'});
        if (evidence.status==='Fail') throw new Error('Approved visual baseline exceeded: '+JSON.stringify(evidence));
    });
}
test('visual comparator detects controlled change',async ({page},info)=>{
    await page.goto(fixturePath);
    const before=await capture(page);
    const repeat=await capture(page);
    const stable=await compare(before,repeat);
    expect(stable.ratio).toBeLessThanOrEqual(threshold);
    await page.locator('#quality-fixture').evaluate(el=>el.style.backgroundColor='#edc2ff');
    const after=await capture(page);
    const result=await compare(before,after);
    expect(result.ratio).toBeGreaterThan(threshold);
    await info.attach('controlled-diff',{body:result.diff,contentType:'image/png'});
});
async function measure(page,url) {
    await page.goto(url,{waitUntil:'load'});
    await page.evaluate(()=>document.fonts.ready);
    return page.evaluate(()=>{
        const entries=[...performance.getEntriesByType('navigation'),...performance.getEntriesByType('resource')];
        return {entries:entries.length, decodedBytes:entries.reduce((a,e)=>a+e.decodedBodySize,0),
            transferBytes:entries.reduce((a,e)=>a+e.transferSize,0)};
    });
}
test('measure relative resource footprint of synthetic feedback',async ({browser},info)=>{
    const samples=[];
    for(let i=0;i<3;i++){
        const pair={};
        for(const [key,url] of [['reference',controlPath],['plugin',fixturePath]]){
            const context=await browser.newContext({storageState:'.auth/student.json',viewport:{width:1280,height:900}});
            try{
                const page=await context.newPage();
                pair[key]=await measure(page,url);
                expect(new URL(page.url()).pathname).not.toContain('/login/');
                if(key==='plugin') await expect(page.locator('#quality-fixture')).toBeVisible();
                else await expect(page.locator('#quality-fixture')).toHaveCount(0);
            }finally{await context.close();}
        }
        samples.push(pair);
    }
    const median=values=>values.sort((a,b)=>a-b)[Math.floor(values.length/2)];
    const deltas={};
    for(const key of ['entries','decodedBytes','transferBytes']) deltas[key]=median(samples.map(s=>s.plugin[key]-s.reference[key]));
    const pass=deltas.entries<=budgets.maxAdditionalEntries && deltas.decodedBytes<=budgets.maxAdditionalDecodedBytes && deltas.transferBytes<=budgets.maxAdditionalTransferBytes;
    const result={status:pass?'Pass':'Fail',reference:controlPath,plugin:fixturePath,samples,deltas,budgets,
        limitation:'Matched Moodle shell with fixture content omitted; median of three fresh-context pairs. Resource Timing is not a full network trace. Provisional fixture-specific budgets.'};
    fs.mkdirSync(path.dirname(root),{recursive:true});
    fs.writeFileSync(path.join(path.dirname(root),'relative-resources.json'),JSON.stringify(result,null,2));
    await info.attach('relative-resources',{body:JSON.stringify(result,null,2),contentType:'application/json'});
    expect(pass).toBe(true);
});
