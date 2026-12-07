const {test,expect}=require('@playwright/test');
const fs=require('node:fs');
const path=require('node:path');
const {tabTo,focusExposed}=require('../helpers/accessible-interactions.cjs');
const {layout,enlargeText,spacing,targetSize,focusStyle}=require('../helpers/visual-accessibility.cjs');
const root=path.resolve(__dirname,'../results/visual-accessibility');
const url='/local/qualitytest/interaction.php';
async function scenario(page,info,id,criteria,body,probe=false){
    let status='Fail',details={};
    const region=page.locator('#quality-interaction');
    fs.mkdirSync(root,{recursive:true});
    try{
        await page.goto(url);
        await expect(region).toBeVisible();
        await page.evaluate(()=>document.fonts.ready);
        await body(region,details);
        status='Pass';
    }finally{
        let screenshot=false;
        try{
            if(await region.isVisible()){
                const image=await page.screenshot({fullPage:true,animations:'disabled'});
                fs.writeFileSync(path.join(root,id+'.png'),image);
                await info.attach('visual-condition',{body:image,contentType:'image/png'});
                screenshot=true;
            }
        }finally{
            const result={id,criteria,status,probe,details,screenshot};
            fs.writeFileSync(path.join(root,id+'.json'),JSON.stringify(result,null,2));
            await info.attach('visual-accessibility-result',{body:JSON.stringify(result),contentType:'application/json'});
        }
    }
}
async function usable(page,region,details){
    const field=region.getByRole('textbox',{name:'Feedback note'});
    const save=region.getByRole('button',{name:'Save note'});
    await tabTo(page,field);
    await page.keyboard.type('Synthetic note');
    await page.keyboard.press('Tab');
    await expect(save).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(region.getByRole('status')).toHaveText('Note saved for this example');
    details.layout=await layout(region);
    expect(details.layout.overflow).toEqual([]);
    expect(details.layout.clipped).toEqual([]);
    expect(details.layout.outside).toEqual([]);
}
test('simulated 200 percent text enlargement',async({page},info)=>{
    await page.setViewportSize({width:1280,height:900});
    await scenario(page,info,'text-enlargement',['1.4.4'],async(region,details)=>{
        details.font=await enlargeText(region);
        expect(details.font.after/details.font.before).toBeCloseTo(2);
        await usable(page,region,details);
    });
});
test('reflow at 320 CSS pixels',async({page},info)=>{
    await page.setViewportSize({width:320,height:900});
    await scenario(page,info,'reflow-320',['1.4.10'],async(region,details)=>{
        expect(await page.evaluate(()=>innerWidth)).toBe(320);
        await usable(page,region,details);
    });
});
test('WCAG text spacing overrides',async({page},info)=>{
    await page.setViewportSize({width:768,height:900});
    await scenario(page,info,'text-spacing',['1.4.12'],async(region,details)=>{
        await spacing(page);
        details.spacing=await region.getByRole('heading',{name:'Accessible interaction example'}).evaluate(el=>{
            const s=getComputedStyle(el),font=parseFloat(s.fontSize);
            return {line:parseFloat(s.lineHeight)/font,letter:parseFloat(s.letterSpacing)/font,word:parseFloat(s.wordSpacing)/font};
        });
        expect(details.spacing.line).toBeCloseTo(1.5);
        expect(details.spacing.letter).toBeCloseTo(.12);
        expect(details.spacing.word).toBeCloseTo(.16);
        await usable(page,region,details);
        details.paragraph=await region.getByRole('status').evaluate(el=>parseFloat(getComputedStyle(el).marginBottom)/parseFloat(getComputedStyle(el).fontSize));
        expect(details.paragraph).toBeCloseTo(2);
    });
});
test('forced colours interaction',async({page},info)=>{
    await page.emulateMedia({forcedColors:'active'});
    await scenario(page,info,'forced-colours',[],async(region,details)=>{
        details.active=await page.evaluate(()=>matchMedia('(forced-colors: active)').matches);
        expect(details.active).toBe(true);
        await usable(page,region,details);
        const save=region.getByRole('button',{name:'Save note'});
        await expect(save).toBeFocused();
        expect(await focusExposed(save)).toBe(true);
    });
});
test('reduced motion interaction',async({page},info)=>{
    await page.emulateMedia({reducedMotion:'reduce'});
    await scenario(page,info,'reduced-motion',[],async(region,details)=>{
        details.active=await page.evaluate(()=>matchMedia('(prefers-reduced-motion: reduce)').matches);
        expect(details.active).toBe(true);
        await tabTo(page,region.getByRole('button',{name:'Open guidance dialogue'}));
        await page.keyboard.press('Enter');
        await expect(page.getByRole('dialog',{name:'Feedback guidance'})).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(page.getByRole('dialog',{name:'Feedback guidance'})).toBeHidden();
        await expect(region.getByRole('button',{name:'Open guidance dialogue'})).toBeFocused();
        details.runningAnimations=await region.evaluate(el=>el.getAnimations({subtree:true}).filter(a=>a.playState==='running').length);
        // Observational only: successful task does not prove all motion is reduced.
    });
});
test('keyboard focus appearance evidence',async({page},info)=>{
    await scenario(page,info,'focus-appearance',['2.4.7'],async(region,details)=>{
        const save=region.getByRole('button',{name:'Save note'});
        details.before=await focusStyle(save);
        await tabTo(page,save);
        details.after=await focusStyle(save);
        expect(await focusExposed(save)).toBe(true);
        expect(details.after).not.toEqual(details.before);
        // CSS change is a signal, not a proof that focus is perceptible.
    });
});
test('selected standalone control target dimensions',async({page},info)=>{
    await page.setViewportSize({width:320,height:900});
    await scenario(page,info,'target-size',['2.5.8'],async(region,details)=>{
        details.targets=[];
        for(const name of ['Open guidance dialogue','Save note']){
            const size=await targetSize(region.getByRole('button',{name}));
            details.targets.push({name,...size});
            expect(size.meets24).toBe(true);
        }
        // Only selected buttons are measured; WCAG spacing and other exceptions require review.
    });
});
test('deliberate horizontal overflow detected',async({page},info)=>{
    await page.setViewportSize({width:320,height:900});
    await scenario(page,info,'probe-reflow',['1.4.10'],async(region,details)=>{
        expect((await layout(region)).overflow).toEqual([]);
        await region.getByRole('button',{name:'Save note'}).evaluate(el=>el.style.minWidth='2000px');
        details.layout=await layout(region);
        expect(details.layout.overflow.length).toBeGreaterThan(0);
    },true);
});
test('deliberate vertical text clipping detected',async({page},info)=>{
    await scenario(page,info,'probe-clipping',['1.4.4','1.4.12'],async(region,details)=>{
        await region.getByRole('heading',{name:'Accessible interaction example'}).evaluate(el=>{
            el.style.cssText='height:4px;overflow:hidden;font-size:32px;line-height:1.5';
        });
        details.layout=await layout(region);
        expect(details.layout.clipped).toContain('quality-interaction-heading');
    },true);
});
test('deliberate undersized target detected',async({page},info)=>{
    await scenario(page,info,'probe-target-size',['2.5.8'],async(region,details)=>{
        const save=region.getByRole('button',{name:'Save note'});
        expect((await targetSize(save)).meets24).toBe(true);
        await save.evaluate(el=>el.style.cssText='width:12px;height:12px;min-width:0;min-height:0;padding:0;border:0;overflow:hidden');
        details.target=await targetSize(save);
        expect(details.target.meets24).toBe(false);
    },true);
});

test('deliberate offscreen control detected',async({page},info)=>{
    await page.setViewportSize({width:320,height:900});
    await scenario(page,info,'probe-offscreen',['1.4.10'],async(region,details)=>{
        expect((await layout(region)).outside).toEqual([]);
        await region.getByRole('button',{name:'Save note'}).evaluate(el=>el.style.transform='translateX(-2000px)');
        details.layout=await layout(region);
        expect(details.layout.outside).toContain('BUTTON');
    },true);
});
