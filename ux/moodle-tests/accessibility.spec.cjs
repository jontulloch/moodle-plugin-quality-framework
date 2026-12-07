const {test,expect}=require('@playwright/test');
const AxeBuilder=require('@axe-core/playwright').default;
const fs=require('node:fs');
const path=require('node:path');
const tags=['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22a','wcag22aa'];
const root=path.resolve(__dirname,'../results/accessibility');
const fixture='/local/qualitytest/index.php';
async function scan(page,scope,bestPractice=false){
    let builder=new AxeBuilder({page}).withTags(bestPractice?['best-practice']:tags);
    if(scope==='plugin') builder=builder.include('#quality-fixture');
    return builder.analyze();
}
function write(name,data){
    fs.mkdirSync(root,{recursive:true});
    fs.writeFileSync(path.join(root,name+'.json'),JSON.stringify(data,null,2));
}
for(const state of ['all','action','strength']){
    test('accessibility inspection: '+state,async({page},info)=>{
        await page.goto(fixture+'?category='+state);
        await expect(page.locator('#quality-fixture article')).toHaveCount(state==='all'?2:1);
        for(const scope of ['plugin','page']){
            const result=await scan(page,scope);
            write(state+'-'+scope,{state,scope,kind:'wcag',result});
            await info.attach(scope+'-wcag',{body:JSON.stringify(result),contentType:'application/json'});
        }
        const advice=await scan(page,'page',true);
        write(state+'-best-practice',{state,scope:'page',kind:'advisory',result:advice});
        // Scope gate: plugin failures block; page-wide findings are independently
        // reported and require triage, since core/theme issues may be outside plugin control.
        const plugin=JSON.parse(fs.readFileSync(path.join(root,state+'-plugin.json'),'utf8'));
        expect(plugin.result.violations.map(v=>({id:v.id,impact:v.impact,nodes:v.nodes.map(n=>n.target)}))).toEqual([]);
    });
}
for(const probe of [
    {name:'unnamed-button',rule:'button-name',change:el=>{const b=document.createElement('button');b.type='button';el.append(b);}},
    {name:'missing-image-alternative',rule:'image-alt',change:el=>{const image=document.createElement('img');image.src='data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 width=%2232%22 height=%2232%22%3E%3Crect width=%2232%22 height=%2232%22 fill=%22blue%22/%3E%3C/svg%3E';el.append(image);}},
    {name:'low-contrast',rule:'color-contrast',change:el=>{const p=document.createElement('p');p.textContent='Deliberately low contrast test text';p.style.cssText='color:#eeeeee;background:#ffffff;font-size:16px;font-weight:400';el.append(p);}},
]){
    test('accessibility fault detection: '+probe.name,async({page},info)=>{
        await page.goto(fixture);
        const before=await scan(page,'plugin');
        expect(before.violations.some(v=>v.id===probe.rule)).toBe(false);
        await page.locator('#quality-fixture').evaluate(probe.change);
        const result=await scan(page,'plugin');
        const detected=result.violations.some(v=>v.id===probe.rule);
        write('probe-'+probe.name,{kind:'probe',name:probe.name,expectedRule:probe.rule,detected});
        await info.attach('deliberate-defect',{body:JSON.stringify(result),contentType:'application/json'});
        expect(detected).toBe(true);
    });
}
