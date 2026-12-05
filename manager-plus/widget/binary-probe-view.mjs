export function mountProbe({app,document,window,origin,now=Date.now}){
 const button=document.getElementById('download'), status=document.getElementById('state');
 let pending=null;
 function accept(metadata){
  const m=metadata?.binaryProbe;
  pending=null;button.disabled=true;
  if(!m||typeof m.href!=='string'||!Number.isSafeInteger(m.expires_at)||now()>=m.expires_at)return;
  try{
   const url=new URL(m.href);
   if(url.origin!==origin||!/^\/_hmp\/download-probe\/[A-Za-z0-9_-]{43}$/.test(url.pathname)||url.search||url.hash||url.username||url.password)return;
  }catch{return;}
  pending=m;button.disabled=false;status.textContent='';
 }
 function legacyUpdate(){
  const m=window.openai?.toolResponseMetadata;
  if(m){const result=m.mcp_tool_result??m.call_tool_result;accept(result?._meta??m);}
 }
 app.ontoolresult=result=>accept(result?._meta);
 app.ontoolcancelled=()=>{pending=null;button.disabled=true;status.textContent='Proef geannuleerd.';};
 window.addEventListener('openai:set_globals',legacyUpdate);
 button.addEventListener('click',async()=>{
  const ticket=pending;pending=null;button.disabled=true;
  if(!ticket||now()>=ticket.expires_at){status.textContent='Verlopen. Start de proef opnieuw.';return;}
  try{
   const result=typeof window.openai?.openExternal==='function'
    ? await window.openai.openExternal({href:ticket.href,redirectUrl:false})
    : await app.openLink({url:ticket.href});
   status.textContent=result?.isError?'Download is niet toegestaan in deze weergave.':'Download aangevraagd.';
  }catch{status.textContent='Download kon niet worden geopend. Start de proef opnieuw.';}
 });
 legacyUpdate();
 return app.connect().catch(()=>{if(!pending)status.textContent='De proefkaart kon geen verbinding maken met ChatGPT.';});
}
