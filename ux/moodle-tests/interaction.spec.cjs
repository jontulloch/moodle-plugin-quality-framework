const {test,expect}=require('@playwright/test');
const AxeBuilder=require('@axe-core/playwright').default;
const fs=require('node:fs');
const path=require('node:path');
const {tabTo,focusExposed,nextFocus}=require('../helpers/accessible-interactions.cjs');
const url='/local/qualitytest/interaction.php';
const root=path.resolve(__dirname,'../results/interactions');
const tags=['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22a','wcag22aa'];
async function scenario(page,info,id,criteria,body,probe=false){
    let status='Fail';
    try{
        await page.goto(url);
        await expect(page.locator('#quality-interaction')).toBeVisible();
        // Moodle executes template JS through its normal page lifecycle.
        await page.waitForLoadState('load');
        await body();
        status='Pass';
    }finally{
        fs.mkdirSync(root,{recursive:true});
        const record={id,criteria,status,probe};
        fs.writeFileSync(path.join(root,id+'.json'),JSON.stringify(record,null,2));
        await info.attach('interaction-result',{body:JSON.stringify(record),contentType:'application/json'});
    }
}
test('keyboard navigation and disclosure',async({page},info)=>{
    await scenario(page,info,'keyboard-disclosure',['2.1.1','2.1.2','2.4.3','4.1.2'],async()=>{
        const start=page.locator('#quality-start'),summary=page.locator('#quality-details summary');
        const link=page.getByRole('link',{name:'Return to guidance example'});
        const open=page.locator('#quality-open');
        await tabTo(page,start);
        await nextFocus(page,summary);
        await page.keyboard.press('Enter');
        await expect(page.locator('#quality-details')).toHaveAttribute('open','');
        await nextFocus(page,link);
        await nextFocus(page,open);
        await nextFocus(page,link,'Shift+Tab');
        await nextFocus(page,summary,'Shift+Tab');
        await page.keyboard.press('Space');
        await expect(page.locator('#quality-details')).not.toHaveAttribute('open','');
        await nextFocus(page,open);
    });
});
test('dialogue keyboard focus, escape and return',async({page},info)=>{
    await scenario(page,info,'dialogue-focus',['2.1.1','2.1.2','2.4.3','4.1.2'],async()=>{
        const open=page.locator('#quality-open'),close=page.locator('#quality-close'),confirm=page.locator('#quality-confirm');
        await tabTo(page,open);
        await page.keyboard.press('Enter');
        const dialog=page.getByRole('dialog',{name:'Feedback guidance'});
        await expect(dialog).toBeVisible();
        await expect(close).toBeFocused();
        await nextFocus(page,confirm);
        await nextFocus(page,close,'Shift+Tab');
        await page.keyboard.press('Escape');
        await expect(dialog).toBeHidden();
        await expect(open).toBeFocused();
        await nextFocus(page,page.locator('#quality-note'));
        await nextFocus(page,open,'Shift+Tab');
        await page.keyboard.press('Enter');
        await nextFocus(page,confirm);
        await page.keyboard.press('Enter');
        await expect(dialog).toBeHidden();
        await expect(open).toBeFocused();
        await expect(page.getByRole('status').filter({hasText:'Guidance confirmed'})).toBeVisible();
    });
});
test('keyboard form validation and live status',async({page},info)=>{
    await scenario(page,info,'form-status',['2.1.1','2.4.3','3.3.1','3.3.2','4.1.2','4.1.3'],async()=>{
        const input=page.getByRole('textbox',{name:'Feedback note'});
        const save=page.getByRole('button',{name:'Save note'});
        await tabTo(page,input);
        await nextFocus(page,save);
        await page.keyboard.press('Enter');
        await expect(input).toBeFocused();
        await expect(input).toHaveAttribute('aria-invalid','true');
        await expect(input).toHaveAccessibleDescription('Enter a note before saving.');
        await expect(page.locator('#quality-error')).toBeVisible();
        await page.keyboard.type('Synthetic feedback note');
        await nextFocus(page,save);
        await page.keyboard.press('Enter');
        await expect(input).not.toHaveAttribute('aria-invalid','true');
        await expect(page.locator('#quality-error')).toBeHidden();
        await expect(page.locator('#quality-status')).toHaveAttribute('aria-live','polite');
        await expect(page.locator('#quality-status')).toHaveText('Note saved for this example');
        await nextFocus(page,page.locator('#quality-end'));
    });
});
test('accessible semantics and open dialogue scan',async({page},info)=>{
    await scenario(page,info,'semantics',['1.3.1','4.1.2','4.1.3'],async()=>{
        const region=page.getByRole('region',{name:'Accessible interaction example'});
        await expect(region.getByRole('textbox',{name:'Feedback note'})).toBeVisible();
        await expect(region.getByRole('button',{name:'Open guidance dialogue'})).toBeVisible();
        await expect(region.getByRole('button',{name:'Save note'})).toBeVisible();
        await expect(region.getByRole('status')).toHaveAttribute('aria-live','polite');
        await info.attach('initial-aria-tree',{body:await region.ariaSnapshot(),contentType:'text/plain'});
        await tabTo(page,page.locator('#quality-open'));
        await page.keyboard.press('Enter');
        const dialog=page.getByRole('dialog',{name:'Feedback guidance'});
        await expect(dialog).toBeVisible();
        await expect(dialog.getByRole('button',{name:'Close guidance'})).toBeFocused();
        await info.attach('dialogue-aria-tree',{body:await dialog.ariaSnapshot(),contentType:'text/plain'});
        const scan=await new AxeBuilder({page}).include('#quality-dialog').withTags(tags).analyze();
        await info.attach('open-dialogue-axe',{body:JSON.stringify(scan),contentType:'application/json'});
        expect(scan.violations.map(v=>v.id)).toEqual([]);
    });
});
for(const width of [320,1280]){
    test('focused control exposed at '+width+'px',async({page},info)=>{
        await page.setViewportSize({width,height:900});
        await scenario(page,info,'focus-exposed-'+width,['2.4.11'],async()=>{
            const open=page.locator('#quality-open');
            await tabTo(page,open);
            expect(await focusExposed(open)).toBe(true);
            await info.attach('focused-control',{body:await page.screenshot({animations:'disabled'}),contentType:'image/png'});
        });
    });
}
test('controlled keyboard trap is detected',async({page},info)=>{
    await scenario(page,info,'probe-keyboard-trap',['2.1.2'],async()=>{
        const open=page.locator('#quality-open'),note=page.locator('#quality-note');
        await tabTo(page,open);
        await nextFocus(page,note);
        await nextFocus(page,open,'Shift+Tab');
        await open.evaluate(el=>el.addEventListener('keydown',e=>{if(e.key==='Tab')e.preventDefault();}));
        await page.keyboard.press('Tab');
        await expect(open).toBeFocused();
        expect(await note.evaluate(el=>document.activeElement===el)).toBe(false);
    },true);
});
test('controlled obscured focus is detected',async({page},info)=>{
    await scenario(page,info,'probe-obscured-focus',['2.4.11'],async()=>{
        const open=page.locator('#quality-open');
        await tabTo(page,open);
        expect(await focusExposed(open)).toBe(true);
        await open.evaluate(el=>{
            const r=el.getBoundingClientRect(),cover=document.createElement('div');
            cover.style.cssText='position:fixed;z-index:2147483647;background:white;left:'+r.left+'px;top:'+r.top+'px;width:'+r.width+'px;height:'+r.height+'px';
            document.body.append(cover);
        });
        expect(await focusExposed(open)).toBe(false);
    },true);
});
test('controlled missing status semantics is detected',async({page},info)=>{
    await scenario(page,info,'probe-missing-status',['4.1.3'],async()=>{
        const status=page.locator('#quality-status');
        await expect(status).toHaveAttribute('role','status');
        await status.evaluate(el=>{el.removeAttribute('role');el.removeAttribute('aria-live');});
        await expect(page.locator('#quality-interaction').getByRole('status')).toHaveCount(0);
        expect(await status.getAttribute('aria-live')).toBeNull();
    },true);
});
