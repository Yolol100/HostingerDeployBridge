// Hostinger loads its entry file through a hosting wrapper. Do not use top-level
// await so wrappers with synchronous ESM loading can still load this entry.
const boot=process.env.HMP_PREVIEW_PUBLIC_URL!==undefined
 ?import('./preview-health.mjs').then(({startPreviewHealthServer})=>startPreviewHealthServer())
 :import('./server.mjs').then(({startServer})=>startServer());
boot.catch(()=>{console.error('Hostinger Manager Plus startup failed');process.exitCode=1;});
