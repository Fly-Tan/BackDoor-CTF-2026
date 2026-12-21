const { webkit } = require('playwright');
const MOD = process.env.MOD_TOKEN;
async function review(url, origin){
  const browser = await webkit.launch();
  const ctx = await browser.newContext();
  await ctx.addCookies([{ name:'ff_mod', value:MOD, url:origin }]);
  const page = await ctx.newPage();
  await page.goto(url, { waitUntil:'commit', timeout:15000 }).catch(()=>{});
  await page.waitForTimeout(1500);
  await browser.close();
}
module.exports = { review };
if (require.main === module) {
  if (!MOD) { console.error('bot: MOD_TOKEN env is required (must match the app)'); process.exit(1); }
  const origin = process.env.ORIGIN || 'http://127.0.0.1:3000';
  (async () => { const seen=new Set();
    for(;;){ try { const q = await (await fetch(origin+'/api/queue', { headers:{ cookie:'ff_mod=' + MOD } })).json();
      for (const id of q) if(!seen.has(id)){ seen.add(id); await review(`${origin}/forms/${id}`, origin); } } catch(_){}
      await new Promise(r=>setTimeout(r,3000)); } })();
}
