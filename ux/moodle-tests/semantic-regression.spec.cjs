const {test,expect}=require('@playwright/test');
const fs=require('node:fs');
const path=require('node:path');
const {tabTo}=require('../helpers/accessible-interactions.cjs');
const root=path.resolve(__dirname,'../results/semantic');
const baseline=path.resolve(__dirname,'../baselines/semantic');
const url='/local/qualitytest/interaction.php';
function compare(actual,expected){return actual.trimEnd()===expected.trimEnd();}
test('semantic baseline candidates and comparison',async({page},info)=>{
    fs.mkdirSync(root,{recursive:true});
    await page.goto(url);
    const region=page.getByRole('region',{name:'Accessible interaction example'});
    await expect(region).toBeVisible();
    const initial=await region.ariaSnapshot();
    await tabTo(page,page.locator('#quality-open'));
    await page.keyboard.press('Enter');
    const dialog=page.getByRole('dialog',{name:'Feedback guidance'});
    await expect(dialog).toBeVisible();
    const samples={initial,dialogue:await dialog.ariaSnapshot()};
    const evidence={};
    for(const [name,actual] of Object.entries(samples)){
        fs.writeFileSync(path.join(root,name+'.yaml'),actual+'\n');
        await info.attach(name+'-semantic-candidate',{body:actual,contentType:'text/plain'});
        const approved=path.join(baseline,name+'.yaml');
        evidence[name]={candidate:true,status:fs.existsSync(approved)?(compare(actual,fs.readFileSync(approved,'utf8'))?'Pass':'Fail'):'Untested'};
    }
    fs.writeFileSync(path.join(root,'semantic-baselines.json'),JSON.stringify(evidence,null,2));
    expect(Object.values(evidence).some(x=>x.status==='Fail')).toBe(false);
});
test('semantic regression comparator detects a real changed accessible name',async({page})=>{
    await page.goto(url);
    const region=page.getByRole('region',{name:'Accessible interaction example'});
    await expect(region).toBeVisible();
    const before=await region.ariaSnapshot();
    expect(compare(await region.ariaSnapshot(),before)).toBe(true);
    await page.locator('#quality-open').evaluate(el=>el.setAttribute('aria-label','Changed name'));
    const after=await region.ariaSnapshot();
    expect(after).toContain('Changed name');
    expect(compare(after,before)).toBe(false);
    const resultPath=path.join(root,'semantic-baselines.json');
    const evidence=JSON.parse(fs.readFileSync(resultPath,'utf8'));
    evidence.probeDetected=true;
    fs.writeFileSync(resultPath,JSON.stringify(evidence,null,2));
});
