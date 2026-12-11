// Scoped measurements: do not silently attribute Moodle theme overflow to a plugin.
async function layout(locator){
    return locator.evaluate(root=>{
        const overflow=[];
        const clipped=[];
        const outside=[];
        const bounds=root.getBoundingClientRect();
        for(const el of [root,...root.querySelectorAll('*')]){
            const s=getComputedStyle(el),r=el.getBoundingClientRect();
            if(!r.width||!r.height||s.visibility==='hidden')continue;
            if(el!==root && !el.closest('dialog[open]') && (r.left<bounds.left-2 || r.right>bounds.right+2)) outside.push(el.id||el.tagName);
            if(el.clientWidth>0 && el.scrollWidth>el.clientWidth+2 &&
                !['INPUT','TEXTAREA','SELECT'].includes(el.tagName)){
                overflow.push(el.id||el.tagName);
            }
            if(el.clientHeight>0 && el.scrollHeight>el.clientHeight+2 &&
                ['hidden','clip'].includes(s.overflowY) && !['INPUT','TEXTAREA','SELECT'].includes(el.tagName)){
                clipped.push(el.id||el.tagName);
            }
        }
        return {overflow,clipped,outside,pageOverflow:document.documentElement.scrollWidth>innerWidth+2};
    });
}
async function enlargeText(locator){
    return locator.evaluate(root=>{
        const elements=[root,...root.querySelectorAll('*')];
        const sizes=elements.map(el=>parseFloat(getComputedStyle(el).fontSize));
        elements.forEach((el,i)=>el.style.setProperty('font-size',sizes[i]*2+'px','important'));
        return {before:sizes[0],after:parseFloat(getComputedStyle(root).fontSize)};
    });
}
async function spacing(page){
    await page.addStyleTag({content:`#quality-interaction, #quality-interaction * {
        line-height:1.5 !important; letter-spacing:.12em !important; word-spacing:.16em !important;
    } #quality-interaction p {margin-bottom:2em !important;}`});
}
async function targetSize(locator){
    return locator.evaluate(el=>{
        const r=el.getBoundingClientRect();
        return {width:r.width,height:r.height,meets24:r.width>=24&&r.height>=24};
    });
}
async function focusStyle(locator){
    return locator.evaluate(el=>{
        const s=getComputedStyle(el);
        return {outline:s.outlineStyle==='none'||s.outlineStyle==='hidden'?'none':s.outlineWidth+' '+s.outlineStyle+' '+s.outlineColor,
            shadow:s.boxShadow,border:s.borderColor,background:s.backgroundColor};
    });
}
module.exports={layout,enlargeText,spacing,targetSize,focusStyle};
