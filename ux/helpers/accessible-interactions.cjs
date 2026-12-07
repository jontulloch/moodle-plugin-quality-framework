const {expect}=require('@playwright/test');
async function tabTo(page,target,max=80){
    for(let i=0;i<max;i++){
        await page.keyboard.press('Tab');
        if(await target.evaluate(el=>el===document.activeElement)) return i+1;
    }
    throw new Error('Target not reached by keyboard within '+max+' Tab presses');
}
async function focusExposed(locator){
    return locator.evaluate(el=>{
        const r=el.getBoundingClientRect();
        if(!r.width||!r.height)return false;
        const points=[[.5,.5],[.25,.25],[.75,.75],[.25,.75],[.75,.25]];
        return points.some(([x,y])=>{
            const top=document.elementFromPoint(r.left+r.width*x,r.top+r.height*y);
            return top&&(top===el||el.contains(top));
        });
    });
}
async function nextFocus(page,target,key='Tab'){
    await page.keyboard.press(key);
    await expect(target).toBeFocused({timeout:1500});
}
module.exports={tabTo,focusExposed,nextFocus};
