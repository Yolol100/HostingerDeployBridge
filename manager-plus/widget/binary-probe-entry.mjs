import {App} from '@modelcontextprotocol/ext-apps';
import {mountProbe} from './binary-probe-view.mjs';

const main=document.querySelector('main[data-download-origin]');
const origin=main?.dataset.downloadOrigin;
if(origin){
 const app=new App({name:'Hosting Manager Plus downloadproef',version:'1.1.0'},{});
 void mountProbe({app,document,window,origin});
}
